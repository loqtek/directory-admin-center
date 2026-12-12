"""Certificate authority primitives: create root/intermediate CAs, sign certificates and CSRs, make CRLs.

RSA (2048/3072/4096) and ECDSA (P-256/384/521). No network, disk or database access here; see
routers/pkistore.py for storage and the API, and pki.py for parsing and chain checks.
"""
import datetime as dt
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID, ObjectIdentifier

from . import pki
from .pki import PkiError

KEY_TYPES = {
    "ec256": "ECDSA P-256", "ec384": "ECDSA P-384", "ec521": "ECDSA P-521",
    "rsa2048": "RSA 2048", "rsa3072": "RSA 3072", "rsa4096": "RSA 4096",
}
_CURVES = {"ec256": ec.SECP256R1, "ec384": ec.SECP384R1, "ec521": ec.SECP521R1}

OID_SMARTCARD = ObjectIdentifier("1.3.6.1.4.1.311.20.2.2")
OID_KDC = ObjectIdentifier("1.3.6.1.5.2.3.5")
OID_UPN = ObjectIdentifier("1.3.6.1.4.1.311.20.2.3")
OID_SID = ObjectIdentifier("1.3.6.1.4.1.311.25.2")   # ties a certificate to one account (KB5014754)

PROFILES = {
    "web": {"label": "Web server", "description": "HTTPS for websites, appliances and the like.", "days": 397, "kind": "host",
            "eku": [EKU.SERVER_AUTH]},
    "dc": {"label": "Domain controller (LDAPS)", "description": "LDAPS and Kerberos on a domain controller.", "days": 397, "kind": "host",
           "eku": [EKU.SERVER_AUTH, EKU.CLIENT_AUTH, OID_KDC]},
    "computer": {"label": "Computer", "description": "A computer or device that has to prove who it is (Wi-Fi, VPN, 802.1X).", "days": 397, "kind": "host",
                 "eku": [EKU.CLIENT_AUTH, EKU.SERVER_AUTH]},
    "user": {"label": "User", "description": "A person: VPN, Wi-Fi, signed email, and optionally smart card sign-in.", "days": 365, "kind": "user",
             "eku": [EKU.CLIENT_AUTH, EKU.EMAIL_PROTECTION]},
    "code": {"label": "Code signing", "description": "Sign scripts and programs.", "days": 365, "kind": "name", "eku": [EKU.CODE_SIGNING]},
}
MAX_DAYS = 1825
# valid from a day ago, so a certificate works right away even where (or if) a clock is hours off
BACKDATE = dt.timedelta(days=1)

REASONS = {"unspecified": x509.ReasonFlags.unspecified, "key_compromise": x509.ReasonFlags.key_compromise,
           "affiliation_changed": x509.ReasonFlags.affiliation_changed, "superseded": x509.ReasonFlags.superseded,
           "cessation_of_operation": x509.ReasonFlags.cessation_of_operation}


# ------------------------------------------------------------------ keys
def new_key(kind: str):
    if kind in _CURVES:
        return ec.generate_private_key(_CURVES[kind]())
    if kind in ("rsa2048", "rsa3072", "rsa4096"):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(kind[3:]))
    raise PkiError(f"Unknown key type {kind}")


def sign_hash(key):
    """Hash to sign with, matched to the signing key's strength."""
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return None
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return {384: hashes.SHA384(), 521: hashes.SHA512()}.get(key.curve.key_size, hashes.SHA256())
    return hashes.SHA256()


def check_public_key(pub):
    if isinstance(pub, rsa.RSAPublicKey):
        if pub.key_size < 2048:
            raise PkiError(f"The request's RSA key is only {pub.key_size} bits; at least 2048 is needed")
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        if pub.curve.name not in ("secp256r1", "secp384r1", "secp521r1"):
            raise PkiError(f"The request uses the curve {pub.curve.name}; use P-256, P-384 or P-521")
    elif not isinstance(pub, ed25519.Ed25519PublicKey):
        raise PkiError("The request's key type isn't supported; use RSA or ECDSA")


# ------------------------------------------------------------------ names
def subject_name(cn: str, org: str = "", ou: str = "", country: str = "") -> x509.Name:
    cn = (cn or "").strip()
    if not cn or len(cn) > 64:
        raise PkiError("The common name needs 1 to 64 characters")
    parts = []
    if country:
        if not re.match(r"^[A-Za-z]{2}$", country):
            raise PkiError("The country is a two-letter code, for example US")
        parts.append(x509.NameAttribute(NameOID.COUNTRY_NAME, country.upper()))
    if org:
        parts.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org.strip()[:64]))
    if ou:
        parts.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou.strip()[:64]))
    parts.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(parts)


def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    size = bytes([n]) if n < 128 else (lambda b: bytes([0x80 | len(b)]) + b)(n.to_bytes((n.bit_length() + 7) // 8, "big"))
    return bytes([tag]) + size + body


def sid_extension(sid: str) -> x509.UnrecognizedExtension:
    """szOID_NTDS_CA_SECURITY_EXT: GeneralNames { otherName { 1.3.6.1.4.1.311.25.2.1, OCTET STRING <sid> } }"""
    oid = bytes.fromhex("060a2b060104018237190201")
    other = _tlv(0xA0, oid + _tlv(0xA0, _tlv(0x04, sid.encode("ascii"))))
    return x509.UnrecognizedExtension(OID_SID, _tlv(0x30, other))


def san_names(values: list, upn: str = "") -> list:
    """'host', '10.0.0.1', 'a@b.c' and URIs to GeneralNames, plus the user principal name."""
    out, seen = [], set()
    for v in values or []:
        v = str(v).strip()
        if not v or v.lower() in seen:
            continue
        seen.add(v.lower())
        if "://" in v:
            out.append(x509.UniformResourceIdentifier(v))
        elif "@" in v:
            if not re.match(r"^[^@\s]+@[^@\s]+$", v) or not v.isascii():
                raise PkiError(f"“{v}” isn't an email address")
            out.append(x509.RFC822Name(v))
        else:
            out += pki._san_list([v])
    if upn:
        if not re.match(r"^[^@\s]+@[^@\s]+$", upn):
            raise PkiError(f"“{upn}” isn't a user principal name (user@domain)")
        out.append(x509.OtherName(OID_UPN, _tlv(0x0C, upn.encode("utf-8"))))
    return out


def describe_sans(ext) -> list:
    out = []
    for g in ext:
        if isinstance(g, x509.OtherName):
            if g.type_id == OID_UPN:
                out.append("UPN: " + g.value[2:].decode("utf-8", "replace"))
        elif isinstance(g, x509.DirectoryName):
            out.append(g.value.rfc4514_string())
        else:
            out.append(str(g.value))
    return out


def all_sans(cert) -> list:
    ext = pki._ext(cert, x509.SubjectAlternativeName)
    return describe_sans(ext) if ext else []


# ------------------------------------------------------------------ CAs
def create_ca(name: x509.Name, key, years: int, issuer_cert=None, issuer_key=None, path_length=None, permitted_dns=None, cdp="", aia=""):
    start = pki.now() - BACKDATE
    end = start + dt.timedelta(days=365 * max(1, min(int(years), 30)))
    if issuer_cert is not None:
        bc = pki._ext(issuer_cert, x509.BasicConstraints)
        if not (bc and bc.ca):
            raise PkiError("The parent certificate isn't a CA")
        if bc.path_length is not None:
            if bc.path_length < 1:
                raise PkiError("The parent CA isn't allowed to have CAs below it (its path length is 0)")
            path_length = bc.path_length - 1 if path_length is None else min(path_length, bc.path_length - 1)
        end = min(end, issuer_cert.not_valid_after_utc)
        if end <= pki.now():
            raise PkiError("The parent CA has expired")
    signer = issuer_key if issuer_key is not None else key
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_cert.subject if issuer_cert is not None else name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
         .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, key_encipherment=False, content_commitment=False,
                                      data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
    if permitted_dns:
        trees = [x509.DNSName(d.strip().lower().lstrip("*").lstrip(".")) for d in permitted_dns if d.strip()]
        if trees:
            b = b.add_extension(x509.NameConstraints(permitted_subtrees=trees, excluded_subtrees=None), critical=True)
    if issuer_cert is not None:
        b = _links(b, issuer_cert, cdp, aia)
    return b.sign(signer, sign_hash(signer))


def _links(b, issuer_cert, cdp, aia):
    ski = pki._ext(issuer_cert, x509.SubjectKeyIdentifier)
    b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski) if ski
                        else x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_cert.public_key()), critical=False)
    if cdp:
        b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier(cdp)], None, None, None)]), critical=False)
    if aia:
        b = b.add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
            x509.oid.AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(aia))]), critical=False)
    return b


# ------------------------------------------------------------------ end-entity certificates
def issue(public_key, name: x509.Name, sans: list, profile: str, days: int, issuer_chain: list, issuer_key, *, sid="", smartcard=False, cdp="", aia=""):
    """Sign a certificate with issuer_chain[0]. issuer_chain: issuing CA first, then its parents."""
    p = PROFILES.get(profile)
    if not p:
        raise PkiError("Unknown certificate type")
    issuer = issuer_chain[0]
    if not pki.key_matches(issuer_key, issuer):
        raise PkiError("The stored CA key doesn't belong to the CA certificate")
    if not pki.describe(issuer)["can_sign_certs"] or not pki.is_ca(issuer):
        raise PkiError("That CA isn't allowed to sign certificates")
    if issuer.not_valid_after_utc <= pki.now():
        raise PkiError("That CA has expired")
    check_public_key(public_key)
    hosts = [str(g.value) for g in sans if isinstance(g, (x509.DNSName, x509.IPAddress))]
    if p["kind"] == "host" and not hosts:
        raise PkiError("Add at least one host name or IP address")
    bad = pki.check_name_constraints(issuer_chain, hosts)
    if bad:
        raise PkiError("The CA's name constraints don't allow: " + ", ".join(bad))
    days = max(1, min(int(days), MAX_DAYS))
    start = pki.now() - BACKDATE
    end = min(start + dt.timedelta(days=days), *(c.not_valid_after_utc for c in issuer_chain))
    is_rsa = isinstance(public_key, rsa.RSAPublicKey)
    eku = list(p["eku"])
    if smartcard and profile in ("user", "dc"):
        eku.append(OID_SMARTCARD)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer.subject).public_key(public_key)
         .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=is_rsa and profile != "code", content_commitment=profile == "user",
                                      data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.ExtendedKeyUsage(eku), critical=False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    if sid:
        b = b.add_extension(sid_extension(sid), critical=False)
    cert = _links(b, issuer, cdp, aia).sign(issuer_key, sign_hash(issuer_key))
    cert.verify_directly_issued_by(issuer)
    return cert


def load_csr(data):
    raw = pki._raw(data)
    try:
        csr = x509.load_pem_x509_csr(raw) if b"-----BEGIN" in raw else x509.load_der_x509_csr(raw)
    except Exception as e:
        raise PkiError(f"That isn't a certificate request (CSR): {e}")
    if not csr.is_signature_valid:
        raise PkiError("The request's signature is wrong, so it may have been altered")
    check_public_key(csr.public_key())
    return csr


def describe_csr(csr) -> dict:
    try:
        sans = describe_sans(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        sans = []
    cn = next((a.value for a in csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)), "")
    org = next((a.value for a in csr.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)), "")
    return {"subject": csr.subject.rfc4514_string(), "cn": cn, "org": org, "sans": sans, "key": pki._key_desc(csr.public_key())}


def csr_pem(csr) -> str:
    return csr.public_bytes(serialization.Encoding.PEM).decode()


# ------------------------------------------------------------------ CRL
def make_crl(issuer_cert, issuer_key, revoked: list, number: int, days: int = 7):
    """revoked: [(serial_int, revoked_at: datetime, reason)]"""
    now = pki.now()
    b = (x509.CertificateRevocationListBuilder().issuer_name(issuer_cert.subject).last_update(now - BACKDATE)
         .next_update(now + dt.timedelta(days=days)).add_extension(x509.CRLNumber(number), critical=False))
    ski = pki._ext(issuer_cert, x509.SubjectKeyIdentifier)
    if ski:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
    for serial, when, reason in revoked:
        r = x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(when)
        if reason and reason != "unspecified":
            r = r.add_extension(x509.CRLReason(REASONS[reason]), critical=False)
        b = b.add_revoked_certificate(r.build())
    return b.sign(issuer_key, sign_hash(issuer_key))
