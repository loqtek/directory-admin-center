"""Certificates: the console's own certificate authority.

Root and intermediate CAs (created here or imported), certificates issued from them, certificate requests
waiting for approval, revocation lists, and putting the results to use (this console's HTTPS, LDAPS on the
domain controllers, trust through Active Directory). Private keys are stored encrypted (crypto.encrypt) and
only leave through an explicit, audited export.
"""
import base64
import datetime as dt
import re
import socket
import ssl
import threading
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel

from .. import adutil, ca, crypto, db, dcstore, permissions, pki, tlsrt
from ..ldapconn import AD, LdapError, probe as ldap_probe
from ..pki import PkiError
from ..remote import Remote, RemoteError
from ..sessions import ad_dep, audit, get as get_session

router = APIRouter(prefix="/api/pki", tags=["certificates"])
public_router = APIRouter(prefix="/api/public/pki", tags=["certificates"])
_crl_lock = threading.Lock()


def _bad(e):
    raise HTTPException(400, str(e))


def _iso(d=None):
    return (d or dt.datetime.now(dt.timezone.utc)).isoformat()


# ------------------------------------------------------------------ CA store
def _cas():
    return db.doc_list("pki_cas")


def _ca(ca_id: int) -> dict:
    d = db.doc_get("pki_cas", int(ca_id))
    if not d:
        raise HTTPException(404, "That CA isn't here any more")
    return d


def _cert_of(doc):
    return pki.load_certs(doc["cert"])[0]


def _key_of(doc):
    if not doc.get("key"):
        raise PkiError(f"The private key of “{doc['name']}” isn't in this console, so it can't sign")
    pem = crypto.decrypt(doc["key"])
    if not pem:
        raise PkiError("The stored private key can't be decrypted (did APP_SECRET_KEY change?)")
    return pki.load_key(pem)


def _chain(doc) -> list:
    """[this CA, its parent, ..., root] from the store."""
    out, cur, all_ = [_cert_of(doc)], doc, {d["id"]: d for d in _cas()}
    while cur.get("parent_id") and cur["parent_id"] in all_ and len(out) < 8:
        cur = all_[cur["parent_id"]]
        out.append(_cert_of(cur))
    return out


def _find_parent(cert, skip_id=None):
    for d in _cas():
        if d["id"] == skip_id:
            continue
        c = _cert_of(d)
        if c.subject == cert.issuer and c != cert:
            try:
                cert.verify_directly_issued_by(c)
                return d["id"]
            except Exception:  # noqa: BLE001 - same name, different key
                continue
    return None


def _save_ca(cert, key=None, name="", source="created") -> int:
    """Store a CA certificate (once), adding the key if we didn't have it yet."""
    sha = pki.fingerprint(cert)
    existing = next((d for d in _cas() if d["sha256"] == sha), None)
    d = existing or {"sha256": sha, "cert": pki.cert_pem(cert), "source": source, "created": _iso(), "key": "", "crl_number": 0,
                     "kind": "root" if pki.is_self_signed(cert) else "intermediate",
                     "name": name or pki.describe(cert)["common_name"] or cert.subject.rfc4514_string()}
    if key is not None:
        if not pki.key_matches(key, cert):
            raise PkiError("The private key doesn't belong to the CA certificate")
        d["key"] = crypto.encrypt(pki.key_pem(key))
    if d["kind"] == "intermediate":
        d["parent_id"] = _find_parent(cert, d.get("id"))
    new_id = db.doc_save("pki_cas", d)
    for other in _cas():  # an ICA imported before its root now finds its parent
        if other["kind"] == "intermediate" and not other.get("parent_id"):
            other["parent_id"] = _find_parent(_cert_of(other), other["id"])
            if other["parent_id"]:
                db.doc_save("pki_cas", other)
    return new_id


def _console_issuer_sha():
    try:
        chain, _ = tlsrt.read_issuer()
        return pki.fingerprint(chain[0]) if chain and tlsrt.get_config()["mode"] == "issued" else ""
    except Exception:  # noqa: BLE001
        return ""


def _ca_view(d, console_sha="", certs=None):
    desc = pki.describe(_cert_of(d))
    certs = certs if certs is not None else db.doc_list("pki_certs")
    mine = [c for c in certs if c["ca_id"] == d["id"]]
    return {"id": d["id"], "name": d["name"], "kind": d["kind"], "parent_id": d.get("parent_id"), "source": d["source"], "created": d["created"],
            "has_key": bool(d.get("key")), "can_issue": bool(d.get("key")) and not desc["expired"] and desc["can_sign_certs"],
            "issued": len(mine), "revoked": sum(1 for c in mine if c.get("revoked")), "console": d["sha256"] == console_sha,
            "ldaps_dcs": [x["name"] for x in dcstore.list_dcs() if x.get("verify_tls") and _cert_of(d).public_bytes(serialization.Encoding.PEM).decode().strip() in (x.get("ca_cert") or "")],
            "cert": desc}


def _settings():
    return db.get_setting("pki") or {}


def _urls(doc):
    base = (_settings().get("base_url") or "").rstrip("/")
    return (f"{base}/{doc['id']}.crl", f"{base}/{doc['id']}.crt") if base else ("", "")


@router.get("/overview")
def overview(request: Request):
    s = get_session(request)
    certs, sha = db.doc_list("pki_certs"), _console_issuer_sha()
    reqs = db.doc_list("pki_requests")
    can_issue = permissions.has(s, "certs.issue")
    return {"cas": [_ca_view(d, sha, certs) for d in _cas()],
            "key_types": [{"id": k, "label": v} for k, v in ca.KEY_TYPES.items()],
            "profiles": [{"id": k, **{x: v[x] for x in ("label", "description", "days", "kind")}} for k, v in ca.PROFILES.items()],
            "pending": sum(1 for r in reqs if r["status"] == "pending" and (can_issue or r["by"] == s.actor)),
            "expiring": sum(1 for c in certs if not c.get("revoked") and not c.get("replaced_by") and 0 <= _days_left(c) < 30),
            "settings": _settings(), "can_issue": can_issue, "can_manage": permissions.has(s, "certs.manage"),
            "default_org": "", "domains": sorted({d["domain"].lower() for d in dcstore.list_dcs() if d.get("domain")})}


class SettingsIn(BaseModel):
    base_url: str = ""


@router.put("/settings")
def save_settings(b: SettingsIn, request: Request):
    s = get_session(request)
    url = b.base_url.strip().rstrip("/")
    if url and not re.match(r"^https?://[^\s/]+(/\S*)?$", url):
        raise HTTPException(400, "Enter a web address, for example http://pki.example.com")
    db.set_setting("pki", {**_settings(), "base_url": url})
    audit(s, "pki.settings", url, True)
    return {"ok": True}


class CaSpec(BaseModel):
    cn: str
    key: str = "ec384"
    years: int = 10


class CreateIn(BaseModel):
    mode: str = "both"             # both | root | intermediate
    org: str = ""
    country: str = ""
    root: CaSpec | None = None
    ica: CaSpec | None = None
    parent_id: int | None = None   # mode intermediate: sign with this CA
    limit_domains: list[str] = []  # name-constrain the ICA to these DNS domains


@router.post("/cas/create")
def create(b: CreateIn, request: Request):
    s = get_session(request)
    out = {}
    try:
        rcert = rkey = parent_doc = None
        if b.mode in ("both", "root"):
            if not b.root:
                raise PkiError("Name the root CA")
            rkey = ca.new_key(b.root.key)
            rcert = ca.create_ca(ca.subject_name(b.root.cn, b.org, country=b.country), rkey, b.root.years, path_length=1)
        elif b.mode == "intermediate":
            if not b.parent_id:
                raise PkiError("Choose the CA that signs the new intermediate CA")
            parent_doc = _ca(b.parent_id)
            rcert, rkey = _cert_of(parent_doc), _key_of(parent_doc)
        else:
            raise PkiError("Unknown mode")
        icert = ikey = None
        if b.mode in ("both", "intermediate"):
            if not b.ica:
                raise PkiError("Name the intermediate CA")
            if b.root and b.ica.cn.strip().lower() == b.root.cn.strip().lower():
                raise PkiError("The root and intermediate CA need different names")
            ikey = ca.new_key(b.ica.key)
            cdp, aia = _urls(parent_doc) if parent_doc else ("", "")
            icert = ca.create_ca(ca.subject_name(b.ica.cn, b.org, country=b.country), ikey, b.ica.years, rcert, rkey, 0, b.limit_domains, cdp, aia)
        if b.mode in ("both", "root"):
            out["root_id"] = _save_ca(rcert, rkey)
        if icert is not None:
            out["ica_id"] = _save_ca(icert, ikey)
    except PkiError as e:
        audit(s, "pki.ca_create", "", False, {"error": str(e)})
        _bad(e)
    audit(s, "pki.ca_create", ", ".join(x.cn for x in (b.root if b.mode != "intermediate" else None, b.ica if b.mode != "root" else None) if x), True, out)
    return out


class ImportIn(BaseModel):
    cert: str = ""
    key: str = ""
    key_password: str = ""
    chain: str = ""
    ca: str = ""
    pfx: str = ""
    pfx_password: str = ""
    dry_run: bool = False


@router.post("/cas/import")
def import_ca(b: ImportIn, request: Request):
    """Import a root and/or intermediate CA. The key is optional: without it the CA is only trusted, not used to sign."""
    s = get_session(request)
    try:
        key = None
        if b.pfx:
            key, primary, extra = pki.load_pfx(b.pfx, b.pfx_password)
        else:
            certs = pki.load_certs(b.cert, "CA certificate")
            primary, extra = (certs[0], certs[1:]) if certs else (None, [])
            if b.key.strip():
                key = pki.load_key(b.key, b.key_password)
        extra = extra + pki.load_certs(b.chain, "intermediate certificate(s)") + pki.load_certs(b.ca, "root CA certificate")
        if primary is None and extra:
            primary, extra = extra[0], extra[1:]
        if primary is None:
            raise PkiError("Add a CA certificate")
        every = [primary] + [c for c in extra if c != primary]
        for c in every:
            d = pki.describe(c)
            if not d["is_ca"]:
                raise PkiError(f"“{d['common_name'] or d['subject']}” isn't a CA certificate, so it can't be imported here")
            if d["expired"]:
                raise PkiError(f"“{d['common_name']}” expired on {d['not_after'][:10]}")
        if key is not None and not pki.key_matches(key, primary):
            match = next((c for c in every if pki.key_matches(key, c)), None)
            if match is None:
                raise PkiError("The private key doesn't belong to any of these certificates")
            primary = match
        roots = [c for c in every if pki.is_self_signed(c)] + [_cert_of(d) for d in _cas() if d["kind"] == "root"]
        warnings = []
        if not pki.is_self_signed(primary):
            pool = [c for c in every if c != primary] + [_cert_of(d) for d in _cas()]
            _, root, errs = pki.build_chain(primary, pool, roots)
            if errs:
                raise PkiError("; ".join(errs))
            if root is None:
                warnings.append("Its root CA isn't here, so the chain can't be checked to the end. Add the root CA certificate too.")
        elif key is not None:
            warnings.append("This is a root CA's private key. Safer: create an intermediate CA under it, then take the root key out of the console.")
        if key is None:
            warnings.append("No private key: the console can trust this CA, but not issue certificates from it.")
        view = [pki.describe(c) for c in every]
        if b.dry_run:
            return {"ok": True, "dry_run": True, "certs": view, "with_key": pki.describe(primary)["common_name"] if key is not None else "", "warnings": warnings}
        ids = {}
        for c in sorted(every, key=lambda c: not pki.is_self_signed(c)):  # roots first, so parents are found
            ids[pki.fingerprint(c)] = _save_ca(c, key if c == primary else None, source="imported")
    except PkiError as e:
        audit(s, "pki.ca_import", "", False, {"error": str(e)})
        _bad(e)
    audit(s, "pki.ca_import", pki.describe(primary)["subject"], True, {"key": key is not None, "count": len(ids)})
    return {"ok": True, "id": ids[pki.fingerprint(primary)], "ids": list(ids.values()), "certs": view, "warnings": warnings}


@router.delete("/cas/{ca_id}")
def delete_ca(ca_id: int, request: Request):
    s = get_session(request)
    d = _ca(ca_id)
    kids = [x["name"] for x in _cas() if x.get("parent_id") == d["id"]]
    live = [c for c in db.doc_list("pki_certs") if c["ca_id"] == d["id"] and not c.get("revoked") and _days_left(c) >= 0]
    if kids:
        raise HTTPException(409, f"Delete the CA below it first: {', '.join(kids)}")
    if live:
        raise HTTPException(409, f"{len(live)} certificate(s) from this CA are still valid. Revoke them first, so they can't be used any more.")
    db.doc_delete("pki_cas", d["id"])
    audit(s, "pki.ca_delete", d["name"], True, {"sha256": d["sha256"], "had_key": bool(d.get("key"))})
    return {"ok": True}


class ExportKeyIn(BaseModel):
    password: str
    remove: bool = False


@router.post("/cas/{ca_id}/export-key")
def export_ca_key(ca_id: int, b: ExportKeyIn, request: Request):
    """Encrypted copy of a CA's key (to keep offline), optionally removing it from the console."""
    s = get_session(request)
    d = _ca(ca_id)
    if len(b.password) < 12:
        raise HTTPException(400, "Protect the key with a password of at least 12 characters")
    try:
        key = _key_of(d)
    except PkiError as e:
        _bad(e)
    data = pkcs12.serialize_key_and_certificates(d["name"].encode(), key, _cert_of(d), _chain(d)[1:] or None,
                                                 serialization.BestAvailableEncryption(b.password.encode()))
    audit(s, "pki.ca_key_export", d["name"], True, {"removed": b.remove})
    return {"filename": _fname(d["name"]) + ".p12", "data": base64.b64encode(data).decode()}


@router.post("/cas/{ca_id}/remove-key")
def remove_ca_key(ca_id: int, request: Request):
    s = get_session(request)
    d = _ca(ca_id)
    d["key"] = ""
    db.doc_save("pki_cas", d)
    audit(s, "pki.ca_key_remove", d["name"], True)
    return {"ok": True}


def _fname(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.")[:60] or "certificate"


@router.get("/cas/{ca_id}/download")
def download_ca(ca_id: int, request: Request, what: str = "cert"):
    get_session(request)
    d = _ca(ca_id)
    if what == "der":
        return Response(_cert_of(d).public_bytes(serialization.Encoding.DER), media_type="application/pkix-cert",
                        headers={"Content-Disposition": f'attachment; filename="{_fname(d["name"])}.cer"'})
    certs = _chain(d) if what == "chain" else [_cert_of(d)]
    return Response(pki.cert_pem(certs), media_type="application/x-pem-file",
                    headers={"Content-Disposition": f'attachment; filename="{_fname(d["name"])}{"-chain" if what == "chain" else ""}.crt"'})


# ------------------------------------------------------------------ revocation list
def _crl(d, force=False):
    with _crl_lock:
        d = _ca(d["id"])
        now = time.time()
        if d.get("crl") and not force and d.get("crl_until", 0) - now > 3 * 86400:
            return base64.b64decode(d["crl"])
        rows = [(int(c["serial"], 16), dt.datetime.fromisoformat(c["revoked"]["at"]), c["revoked"]["reason"])
                for c in db.doc_list("pki_certs") if c["ca_id"] == d["id"] and c.get("revoked")]
        d["crl_number"] = int(d.get("crl_number") or 0) + 1
        crl = ca.make_crl(_cert_of(d), _key_of(d), rows, d["crl_number"])
        der = crl.public_bytes(serialization.Encoding.DER)
        d["crl"], d["crl_until"] = base64.b64encode(der).decode(), now + 7 * 86400
        db.doc_save("pki_cas", d)
        return der


@public_router.get("/{name}")
def public_file(name: str):
    """CRLs and CA certificates for relying parties (no sign-in; both are public by nature)."""
    m = re.match(r"^(\d+)\.(crl|crt)$", name)
    if not m:
        raise HTTPException(404)
    d = _ca(int(m.group(1)))
    if m.group(2) == "crt":
        return Response(_cert_of(d).public_bytes(serialization.Encoding.DER), media_type="application/pkix-cert")
    try:
        return Response(_crl(d), media_type="application/pkix-crl")
    except PkiError:
        raise HTTPException(404, "This CA has no revocation list here")


# ------------------------------------------------------------------ certificates
def _days_left(c) -> float:
    return (dt.datetime.fromisoformat(c["not_after"]) - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400


def _cert_view(c, names):
    left = _days_left(c)
    return {k: c.get(k) for k in ("id", "ca_id", "profile", "subject", "cn", "sans", "serial", "not_before", "not_after", "by", "created", "owner",
                                  "revoked", "key_desc", "request_id", "sha256", "smartcard")} | {
        "ca": names.get(c["ca_id"], "(deleted CA)"), "has_key": bool(c.get("key")), "days_left": int(left),
        "status": "revoked" if c.get("revoked") else "expired" if left < 0 else "replaced" if c.get("replaced_by") else "expiring" if left < 30 else "valid"}


@router.get("/certs")
def list_certs(request: Request):
    get_session(request)
    names = {d["id"]: d["name"] for d in _cas()}
    return sorted((_cert_view(c, names) for c in db.doc_list("pki_certs")), key=lambda c: -c["id"])


def _get_cert(cert_id: int) -> dict:
    c = db.doc_get("pki_certs", int(cert_id))
    if not c:
        raise HTTPException(404, "That certificate isn't here any more")
    return c


@router.get("/certs/{cert_id}")
def cert_detail(cert_id: int, request: Request):
    get_session(request)
    c = _get_cert(cert_id)
    cert = pki.load_certs(c["cert"])[0]
    return {**_cert_view(c, {d["id"]: d["name"] for d in _cas()}), "detail": pki.describe(cert), "pem": c["cert"]}


def _issue(s, ca_id, public_key, *, profile, cn, org="", ou="", sans=(), upn="", sid="", days=0, smartcard=False, key=None, owner="", request_id=None):
    doc = _ca(ca_id)
    ikey = _key_of(doc)
    cdp, aia = _urls(doc)
    cert = ca.issue(public_key, ca.subject_name(cn, org, ou), ca.san_names(list(sans), upn), profile, days or ca.PROFILES[profile]["days"],
                    _chain(doc), ikey, sid=sid, smartcard=smartcard, cdp=cdp, aia=aia)
    rec = {"ca_id": doc["id"], "profile": profile, "subject": cert.subject.rfc4514_string(), "cn": cn.strip(), "sans": ca.all_sans(cert),
           "serial": format(cert.serial_number, "X"), "not_before": cert.not_valid_before_utc.isoformat(), "not_after": cert.not_valid_after_utc.isoformat(),
           "cert": pki.cert_pem(cert), "sha256": pki.fingerprint(cert), "key": crypto.encrypt(pki.key_pem(key)) if key is not None else "",
           "key_desc": pki._key_desc(public_key), "by": s.actor, "created": _iso(), "owner": owner, "revoked": None, "request_id": request_id,
           "smartcard": smartcard}
    rec["id"] = db.doc_save("pki_certs", rec)
    audit(s, "pki.issue", rec["subject"], True, {"profile": profile, "ca": doc["name"], "serial": rec["serial"], "sans": rec["sans"], "smartcard": smartcard, "sid": sid})
    return rec


class IssueIn(BaseModel):
    ca_id: int
    profile: str
    key: str = "ec256"
    cn: str = ""
    org: str = ""
    ou: str = ""
    sans: list[str] = []
    user_dn: str = ""          # profile user: take name, UPN, email and SID from this account
    smartcard: bool = False    # profile user: also allow smart card sign-in to Windows
    days: int = 0


def _user_names(ad: AD, dn: str):
    e = ad.get(dn, ["displayName", "name", "userPrincipalName", "sAMAccountName", "mail", "objectSid"])
    if not e:
        raise HTTPException(404, "That user isn't in the directory")
    f = lambda a: adutil.first(e, a, "") or ""  # noqa: E731
    return {"cn": (f("displayName") or f("name"))[:64], "upn": f("userPrincipalName") or f"{f('sAMAccountName')}@{ad.info['domain']}", "mail": f("mail"), "sid": f("objectSid")}


def _issue_any(s, request: Request, b: IssueIn, public_key, key, request_id=None):
    if b.profile not in ca.PROFILES:
        raise HTTPException(400, "Choose the kind of certificate")
    cn, sans, upn, sid = b.cn.strip(), [x.strip() for x in b.sans if x.strip()], "", ""
    if b.smartcard and b.profile == "user" and not b.user_dn:
        raise HTTPException(400, "Choose the directory user for smart card sign-in")
    if b.profile == "user" and b.user_dn:
        gen = ad_dep(request)
        ad = next(gen)
        try:
            u = _user_names(ad, b.user_dn)
        finally:
            gen.close()
        cn, upn, sid = cn or u["cn"], u["upn"], u["sid"]
        if u["mail"] and u["mail"].lower() not in [x.lower() for x in sans]:
            sans.append(u["mail"])
    if ca.PROFILES[b.profile]["kind"] == "host":
        if not cn and not sans:
            raise PkiError("Add at least one host name or IP address")
        if not cn and sans:
            cn = sans[0][:64]
        if cn and not any(x.lower() == cn.lower() for x in sans) and re.match(r"^[\w.*-]+$", cn):
            sans.insert(0, cn)
    return _issue(s, b.ca_id, public_key, profile=b.profile, cn=cn, org=b.org, ou=b.ou, sans=sans, upn=upn, sid=sid, days=b.days,
                  smartcard=b.smartcard, key=key, owner=b.user_dn, request_id=request_id)


@router.post("/issue")
def issue(b: IssueIn, request: Request):
    s = get_session(request)
    try:
        key = ca.new_key(b.key)
        rec = _issue_any(s, request, b, key.public_key(), key)
    except PkiError as e:
        audit(s, "pki.issue", b.cn, False, {"error": str(e)})
        _bad(e)
    return {"id": rec["id"], "subject": rec["subject"], "not_after": rec["not_after"]}


class ExportIn(BaseModel):
    format: str = "pem"   # pem | chain | der | key | pfx
    password: str = ""


@router.post("/certs/{cert_id}/export")
def export(cert_id: int, b: ExportIn, request: Request):
    s = get_session(request)
    c = _get_cert(cert_id)
    cert = pki.load_certs(c["cert"])[0]
    doc = db.doc_get("pki_cas", c["ca_id"])
    chain = _chain(doc) if doc else []
    name = _fname(c["cn"])
    if b.format in ("key", "pfx"):
        if not c.get("key"):
            raise HTTPException(409, "The private key isn't here: it stayed with whoever made the request, or was removed")
        if len(b.password) < 8:
            raise HTTPException(400, "Protect the private key with a password of at least 8 characters")
        key = pki.load_key(crypto.decrypt(c["key"]))
        enc = serialization.BestAvailableEncryption(b.password.encode())
        if b.format == "key":
            data, fn = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc), name + ".key"
        else:
            data, fn = pkcs12.serialize_key_and_certificates(c["cn"].encode(), key, cert, chain or None, enc), name + ".pfx"
        audit(s, "pki.key_export", c["subject"], True, {"format": b.format, "serial": c["serial"]})
    elif b.format == "der":
        data, fn = cert.public_bytes(serialization.Encoding.DER), name + ".cer"
    elif b.format == "chain":
        data, fn = pki.cert_pem([cert] + [x for x in chain if not pki.is_self_signed(x)]).encode(), name + "-fullchain.crt"
    else:
        data, fn = c["cert"].encode(), name + ".crt"
    return {"filename": fn, "data": base64.b64encode(data).decode()}


@router.post("/certs/{cert_id}/forget-key")
def forget_key(cert_id: int, request: Request):
    s = get_session(request)
    c = _get_cert(cert_id)
    c["key"] = ""
    db.doc_save("pki_certs", c)
    audit(s, "pki.key_forget", c["subject"], True, {"serial": c["serial"]})
    return {"ok": True}


def _revoke(s, c, reason: str) -> bool:
    """Revoke a certificate; False when its CA's key is offline, so the CRL can't be re-signed here."""
    c["revoked"] = {"at": _iso(dt.datetime.now(dt.timezone.utc).replace(microsecond=0)), "reason": reason, "by": s.actor}
    db.doc_save("pki_certs", c)
    audit(s, "pki.revoke", c["subject"], True, {"serial": c["serial"], "reason": reason})
    try:
        _crl(_ca(c["ca_id"]), force=True)
        return True
    except (PkiError, HTTPException):
        return False


class RevokeIn(BaseModel):
    reason: str = "unspecified"


@router.post("/certs/{cert_id}/revoke")
def revoke(cert_id: int, b: RevokeIn, request: Request):
    s = get_session(request)
    c = _get_cert(cert_id)
    if b.reason not in ca.REASONS:
        raise HTTPException(400, "Unknown reason")
    if c.get("revoked"):
        raise HTTPException(409, "Already revoked")
    return {"ok": True, "crl": _revoke(s, c, b.reason)}


# ------------------------------------------------------------------ requests
class RequestIn(BaseModel):
    csr: str = ""
    profile: str = "web"
    cn: str = ""
    sans: list[str] = []
    user_dn: str = ""
    note: str = ""
    dry_run: bool = False


@router.post("/requests")
def submit(b: RequestIn, request: Request):
    s = get_session(request)
    if b.profile not in ca.PROFILES:
        raise HTTPException(400, "Choose the kind of certificate")
    rec = {"status": "pending", "profile": b.profile, "by": s.actor, "created": _iso(), "note": b.note.strip()[:1000], "user_dn": b.user_dn,
           "cn": b.cn.strip(), "org": "", "sans": [x.strip() for x in b.sans if x.strip()], "csr": "", "key": ""}
    try:
        if b.csr.strip():
            csr = ca.load_csr(b.csr)
            d = ca.describe_csr(csr)
            rec.update(csr=ca.csr_pem(csr), cn=d["cn"], org=d["org"], sans=[x for x in d["sans"] if not x.startswith("UPN: ")], key=d["key"])
            if b.dry_run:
                return {"dry_run": True, **d}
        elif not rec["cn"] and not rec["user_dn"] and not rec["sans"]:
            raise PkiError("Paste a certificate request (CSR), or say what the certificate is for")
    except PkiError as e:
        _bad(e)
    rid = db.doc_save("pki_requests", rec)
    audit(s, "pki.request", rec["cn"] or rec["user_dn"], True, {"id": rid, "profile": b.profile, "csr": bool(rec["csr"])})
    return {"id": rid}


@router.get("/requests")
def list_requests(request: Request):
    s = get_session(request)
    mine_only = not permissions.has(s, "certs.issue")
    return sorted((r for r in db.doc_list("pki_requests") if not mine_only or r["by"] == s.actor), key=lambda r: (r["status"] != "pending", -r["id"]))


class DecideIn(BaseModel):
    ca_id: int = 0
    profile: str = ""
    cn: str = ""
    sans: list[str] | None = None
    days: int = 0
    key: str = "ec256"
    smartcard: bool = False
    reason: str = ""


def _pending(rid):
    r = db.doc_get("pki_requests", int(rid))
    if not r:
        raise HTTPException(404, "That request isn't here any more")
    if r["status"] != "pending":
        raise HTTPException(409, f"This request was already {r['status']}")
    return r


@router.post("/requests/{rid}/approve")
def approve(rid: int, b: DecideIn, request: Request):
    s = get_session(request)
    r = _pending(rid)
    try:
        key = None if r["csr"] else ca.new_key(b.key)
        pub = ca.load_csr(r["csr"]).public_key() if r["csr"] else key.public_key()
        rec = _issue_any(s, request, IssueIn(ca_id=b.ca_id, profile=b.profile or r["profile"], cn=b.cn or r["cn"], org=r.get("org", ""),
                                             sans=r["sans"] if b.sans is None else b.sans, user_dn=r["user_dn"], smartcard=b.smartcard, days=b.days),
                         pub, key, request_id=r["id"])
    except PkiError as e:
        _bad(e)
    r.update(status="approved", decided_by=s.actor, decided=_iso(), cert_id=rec["id"])
    db.doc_save("pki_requests", r)
    audit(s, "pki.request_approve", rec["subject"], True, {"request": r["id"], "by": r["by"]})
    return {"ok": True, "cert_id": rec["id"]}


@router.post("/requests/{rid}/deny")
def deny(rid: int, b: DecideIn, request: Request):
    s = get_session(request)
    r = _pending(rid)
    r.update(status="denied", decided_by=s.actor, decided=_iso(), reason=b.reason.strip()[:1000])
    db.doc_save("pki_requests", r)
    audit(s, "pki.request_deny", r["cn"] or r["user_dn"], True, {"request": r["id"], "by": r["by"], "reason": r["reason"]})
    return {"ok": True}


# ------------------------------------------------------------------ put them to use: this console
class ConsoleIn(BaseModel):
    hostnames: list[str] = []
    validity_days: int = 90


@router.post("/cas/{ca_id}/use-for-console")
def use_for_console(ca_id: int, b: ConsoleIn, request: Request):
    """This CA issues (and keeps renewing) the console's own HTTPS certificate."""
    s = get_session(request)
    permissions.require(s, "settings.manage")
    d = _ca(ca_id)
    try:
        key, chain = _key_of(d), _chain(d)
        cfg = tlsrt.get_config()
        hosts = [h.strip() for h in b.hostnames if h.strip()] or cfg["hostnames"]
        bad = pki.check_name_constraints(chain, hosts)
        if bad:
            raise PkiError("This CA may not issue for: " + ", ".join(bad) + ". Remove those names, or use a CA without that limit.")
        tlsrt.store_issuer([c for i, c in enumerate(chain) if i == 0 or not pki.is_self_signed(c)], key)
        cfg.update(mode="issued", hostnames=hosts, validity_days=max(1, min(int(b.validity_days), 397)))
        if pki.is_self_signed(chain[-1]):
            tlsrt._write(tlsrt.CA_CRT, pki.cert_pem(chain[-1]))
        leaf = tlsrt.issue_now(cfg)
    except PkiError as e:
        _bad(e)
    audit(s, "tls.use_ca", d["name"], True, {"hostnames": hosts, "leaf_sha256": leaf["sha256"]})
    return {"ok": True, "server": leaf}


# ------------------------------------------------------------------ put them to use: LDAPS
def _bundle(d):
    return pki.cert_pem(_chain(d))


def _trust_dc(dc, d) -> str:
    """Verify this DC's LDAPS certificate against CA d from now on. Only saved if that works; returns why not, or ''."""
    p = ldap_probe({**dc, "verify_tls": True, "ca_cert": _bundle(d)})
    if p["ok"]:
        raw = db.doc_get("dcs", dc["id"])
        raw.update(verify_tls=True, ca_cert=_bundle(d))
        db.doc_save("dcs", raw)
        return ""
    err = str(p.get("error"))
    return (f"its certificate isn't for the name {dc['host']}" if "hostname" in err.lower() or "ip address mismatch" in err.lower() or "match" in err.lower()
            else "its certificate wasn't issued by this CA" if "self-signed" in err or "unable to get" in err or "verify failed" in err else err)


class TrustIn(BaseModel):
    dc_ids: list[int] = []
    off: bool = False


@router.post("/cas/{ca_id}/trust-ldaps")
def trust_ldaps(ca_id: int, b: TrustIn, request: Request):
    """Verify the DCs' LDAPS certificates against this CA. A DC is only switched over after that works for it."""
    s = get_session(request)
    permissions.require(s, "settings.manage")
    d = _ca(ca_id)
    results = []
    for dc in dcstore.list_dcs():
        if b.dc_ids and dc["id"] not in b.dc_ids:
            continue
        if not (dc.get("use_ssl") or dc.get("start_tls")):
            results.append({"dc": dc["name"], "ok": False, "error": "Doesn't use TLS"})
            continue
        raw = db.doc_get("dcs", dc["id"])
        if b.off:
            raw.update(verify_tls=False, ca_cert="")
            db.doc_save("dcs", raw)
            results.append({"dc": dc["name"], "ok": True})
            continue
        why = _trust_dc(dc, d)
        results.append({"dc": dc["name"], "ok": not why, **({"error": why} if why else {})})
    audit(s, "pki.trust_ldaps", d["name"], any(x["ok"] for x in results), {"off": b.off, "results": results})
    return {"results": results}



def _ldaps_port(dc) -> int:
    """The LDAPS port, also for a DC the console itself reaches with StartTLS on 389."""
    return int(dc.get("port") or 636) if dc.get("use_ssl") else 636


def _served_sha(dc) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((dc["host"], _ldaps_port(dc)), 5) as sock, ctx.wrap_socket(sock) as tls:
        return pki.fingerprint(pki.load_certs(tls.getpeercert(binary_form=True))[0])


class InstallIn(BaseModel):
    dc_id: int


@router.post("/certs/{cert_id}/install-dc")
def install_dc(cert_id: int, b: InstallIn, request: Request):
    """Make a Samba DC serve this certificate for LDAPS: back up its TLS files, replace them, restart Samba, check that it
    really serves the new certificate, and put the old files back if not."""
    s = get_session(request)
    permissions.require(s, "dcs.manage")
    c = _get_cert(cert_id)
    dc = dcstore.get_dc(b.dc_id)
    if not dc:
        raise HTTPException(404, "Unknown domain controller")
    if dc.get("type") == "windows":
        raise HTTPException(400, "On a Windows DC, export the certificate as PFX and import it into the computer's Personal store; Windows picks it up by itself.")
    if c.get("revoked") or _days_left(c) < 0:
        raise HTTPException(409, "This certificate is revoked or expired")
    if not c.get("key"):
        raise HTTPException(409, "The private key isn't in the console, so it can't be installed")
    if c["profile"] not in ("dc", "web", "computer"):
        raise HTTPException(400, "Only server certificates can be used for LDAPS")
    short = dc["host"].lower()
    names = [x.lower() for x in pki.sans(pki.load_certs(c["cert"])[0])]
    if short not in names and not any(n.startswith("*.") and short.split(".", 1)[-1] == n[2:] for n in names):
        raise HTTPException(400, f"The certificate doesn't include the name {dc['host']}, so clients would reject it")
    return install_on_dc(s, c, dc)


def install_on_dc(s, c, dc) -> dict:
    """Put certificate c (with its key) on a Samba DC. Raises HTTPException, with the old files back in place, if it doesn't work out."""
    cert = pki.load_certs(c["cert"])[0]
    doc = db.doc_get("pki_cas", c["ca_id"])
    chain = _chain(doc) if doc else []
    ts = time.strftime("%Y%m%d%H%M%S")
    parts = {"keyfile": crypto.decrypt(c["key"]), "certfile": pki.cert_pem([cert] + [x for x in chain if not pki.is_self_signed(x)]),
             "cafile": pki.cert_pem(chain[-1:]) if chain else ""}
    steps = []
    try:
        with Remote(dc) as r:
            f = dict(x.split("=", 1) for x in r.root_check("tls-paths")["stdout"].splitlines() if "=" in x)
            restart = bool(f.get("systemd"))
            written = [k for k, text in parts.items() if text]

            def rollback():  # only the files this install replaced
                r.root("tls-rollback", ts, *written)
                if restart:
                    r.root("restart-samba", timeout=180)
            for k in written:
                r.root_check("tls-install", k, ts, stdin=base64.b64encode(parts[k].encode()))
            steps.append(f"Installed the certificate (old files kept as *.adac-{ts})")
            if c.get("replaced_by"):  # back in use: warn about its expiry again
                c["replaced_by"] = None
                db.doc_save("pki_certs", c)
            if not restart:
                audit(s, "pki.install_dc", dc["name"], True, {"cert": c["subject"], "restarted": False})
                return {"ok": True, "restarted": False, "steps": steps + ["This DC doesn't run Samba through systemd: restart Samba yourself to use it"]}
            res = r.root("restart-samba", timeout=180)
            served = ""
            for _ in range(20):
                time.sleep(2)
                try:
                    served = _served_sha(dc)
                    if served == c["sha256"]:
                        break
                except (OSError, PkiError):
                    continue
            if res["code"] != 0 or served != c["sha256"]:
                rollback()
                raise RemoteError("Samba didn't come back with the new certificate, so the old files were put back"
                                  + (": " + (res["stderr"] or res["stdout"]).strip()[-300:] if res["code"] else ""), 502)
            steps.append("Samba restarted and LDAPS serves the new certificate")
    except RemoteError as e:
        audit(s, "pki.install_dc", dc["name"], False, {"cert": c["subject"], "error": e.message})
        raise HTTPException(e.status, e.message)
    audit(s, "pki.install_dc", dc["name"], True, {"cert": c["subject"], "serial": c["serial"], "restarted": True})
    return {"ok": True, "restarted": True, "steps": steps}


# ------------------------------------------------------------------ put them to use: Active Directory
def _pks(ad: AD):
    return "CN=Public Key Services,CN=Services," + ad.info["config_nc"]


def _b64(der: bytes):
    return {"$binary": base64.b64encode(der).decode()}


def _publish(ad: AD, parent: str, name: str, der: bytes, extra_value=False):
    """Create or update a certificationAuthority object holding this CA certificate."""
    if not ad.get(parent, ["1.1"]):
        ad.add(parent, ["top", "container"], {})
    dn = f"CN={adutil.escape_rdn(name)},{parent}"
    if ad.get(dn, ["1.1"]):
        try:
            ad.modify(dn, {"cACertificate": ("add" if extra_value else "replace", [_b64(der)])})
        except LdapError as e:
            if not (extra_value and "already exists" in e.message):
                raise
    else:
        ad.add(dn, ["top", "certificationAuthority"], {"cACertificate": _b64(der), "authorityRevocationList": _b64(b"\x00"), "certificateRevocationList": _b64(b"\x00")})
    return dn


class PublishIn(BaseModel):
    nt_auth: bool = False   # also trust it for signing in (smart cards, Wi-Fi/VPN through AD)


@router.post("/cas/{ca_id}/publish-ad")
def publish_ad(ca_id: int, b: PublishIn, ad: AD = Depends(ad_dep)):
    """Make domain members trust this CA: like certutil -dspublish."""
    d = _ca(ca_id)
    certs = _chain(d)
    if not pki.is_self_signed(certs[-1]):
        raise HTTPException(409, "Its root CA certificate isn't in the console. Import it first.")
    done = []
    try:
        for c in certs:
            der, cn = c.public_bytes(serialization.Encoding.DER), pki.describe(c)["common_name"]
            if pki.is_self_signed(c):
                done.append(_publish(ad, "CN=Certification Authorities," + _pks(ad), cn, der))
            done.append(_publish(ad, "CN=AIA," + _pks(ad), cn, der))
        if b.nt_auth:
            done.append(_publish(ad, _pks(ad), "NTAuthCertificates", certs[0].public_bytes(serialization.Encoding.DER), extra_value=True))
    except LdapError as e:
        audit(ad, "pki.publish_ad", d["name"], False, {"error": e.message, "done": done})
        raise HTTPException(e.status, f"{e.message} (publishing needs Enterprise Admins)")
    audit(ad, "pki.publish_ad", d["name"], True, {"nt_auth": b.nt_auth, "objects": done})
    return {"ok": True, "objects": done}


@router.post("/certs/{cert_id}/publish-user")
def publish_user(cert_id: int, ad: AD = Depends(ad_dep)):
    """Add a user's certificate to their account (for encrypted email)."""
    c = _get_cert(cert_id)
    if not c.get("owner"):
        raise HTTPException(400, "This certificate doesn't belong to a directory user")
    der = pki.load_certs(c["cert"])[0].public_bytes(serialization.Encoding.DER)
    try:
        ad.modify(c["owner"], {"userCertificate": ("add", [_b64(der)])})
    except LdapError as e:
        if "already exists" not in e.message:
            raise
    audit(ad, "pki.publish_user", c["owner"], True, {"serial": c["serial"]})
    return {"ok": True}
