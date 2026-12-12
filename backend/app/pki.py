"""Certificate helpers: parse PEM/DER/PFX, describe, verify chains, issue server certs.

Used by the TLS settings page. Nothing here touches the network or the disk."""
import base64
import datetime as dt
import ipaddress
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PEM_CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


class PkiError(Exception):
    pass


def now():
    return dt.datetime.now(dt.timezone.utc)


# ------------------------------------------------------------------ parsing
def _raw(data) -> bytes:
    """Accept PEM text, or 'base64:<...>' for binary uploads (DER / PFX)."""
    if data is None:
        return b""
    if isinstance(data, bytes):
        return data
    data = data.strip()
    if data.startswith("base64:"):
        try:
            return base64.b64decode(data[7:])
        except Exception:
            raise PkiError("Uploaded file is not valid base64")
    return data.encode()


def load_certs(data, what="certificate") -> list:
    raw = _raw(data)
    if not raw:
        return []
    blocks = PEM_CERT_RE.findall(raw)
    try:
        if blocks:
            return [x509.load_pem_x509_certificate(b) for b in blocks]
        if b"-----BEGIN" in raw:
            raise PkiError(f"The {what} is PEM but not a certificate (did you paste a key or CSR?)")
        return [x509.load_der_x509_certificate(raw)]
    except PkiError:
        raise
    except Exception as e:
        raise PkiError(f"Could not read the {what}: {e}")


def load_key(data, password: str = ""):
    raw = _raw(data)
    if not raw:
        return None
    pw = password.encode() if password else None
    loaders = (serialization.load_pem_private_key,) if b"-----BEGIN" in raw else (serialization.load_der_private_key,)
    for load in loaders:
        try:
            return load(raw, password=pw)
        except TypeError as e:
            if "encrypted" in str(e).lower() or "password" in str(e).lower():
                raise PkiError("The private key is encrypted: enter its password")
            raise PkiError(f"Could not read the private key: {e}")
        except ValueError as e:
            if pw is not None:
                raise PkiError("Could not decrypt the private key: wrong password?")
            raise PkiError(f"Could not read the private key: {e}")
    raise PkiError("Could not read the private key")


def load_pfx(data, password: str = ""):
    raw = _raw(data)
    try:
        key, cert, extra = pkcs12.load_key_and_certificates(raw, password.encode() if password else None)
    except ValueError as e:
        raise PkiError(f"Could not open the PFX/P12 file (wrong password?): {e}")
    if cert is None:
        raise PkiError("The PFX file contains no certificate")
    return key, cert, list(extra or [])


# ------------------------------------------------------------------ description
def _key_desc(pub) -> str:
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA {pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "ECDSA " + {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(pub.curve.name, pub.curve.name)
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    return type(pub).__name__


def _ext(cert, cls):
    try:
        return cert.extensions.get_extension_for_class(cls).value
    except x509.ExtensionNotFound:
        return None


def sans(cert) -> list:
    san = _ext(cert, x509.SubjectAlternativeName)
    if not san:
        return []
    return [str(v) for v in san.get_values_for_type(x509.DNSName)] + \
           [str(v) for v in san.get_values_for_type(x509.IPAddress)]


def is_ca(cert) -> bool:
    bc = _ext(cert, x509.BasicConstraints)
    return bool(bc and bc.ca)


def is_self_signed(cert) -> bool:
    if cert.issuer != cert.subject:
        return False
    try:
        cert.verify_directly_issued_by(cert)
        return True
    except Exception:
        return False


def fingerprint(cert, algo=hashes.SHA256()) -> str:
    return cert.fingerprint(algo).hex(":").upper()


def describe(cert) -> dict:
    bc = _ext(cert, x509.BasicConstraints)
    nc = _ext(cert, x509.NameConstraints)
    ku = _ext(cert, x509.KeyUsage)
    left = (cert.not_valid_after_utc - now()).total_seconds() / 86400
    return {
        "subject": cert.subject.rfc4514_string(),
        "common_name": next((a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)), ""),
        "issuer": cert.issuer.rfc4514_string(),
        "sans": sans(cert),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "days_left": int(left) if left >= 0 else -1,
        "expired": left < 0,
        "serial": format(cert.serial_number, "X"),
        "sha256": fingerprint(cert),
        "sha1": fingerprint(cert, hashes.SHA1()),
        "key": _key_desc(cert.public_key()),
        "is_ca": bool(bc and bc.ca),
        "path_length": bc.path_length if bc and bc.ca else None,
        "self_signed": is_self_signed(cert),
        "can_sign_certs": bool(ku and ku.key_cert_sign) if ku else bool(bc and bc.ca),
        "name_constraints": None if not nc else {
            "permitted": [str(g.value) for g in (nc.permitted_subtrees or [])],
            "excluded": [str(g.value) for g in (nc.excluded_subtrees or [])],
        },
    }


def key_matches(key, cert) -> bool:
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    enc = serialization.Encoding.DER
    return key.public_key().public_bytes(enc, fmt) == cert.public_key().public_bytes(enc, fmt)


# ------------------------------------------------------------------ chains
def build_chain(leaf, pool: list, roots: list):
    """Order the chain leaf -> ... -> root using the certificates supplied.
    Returns (chain_without_root, root_or_None, errors)."""
    errors, chain, cur, seen = [], [], leaf, set()
    candidates = [c for c in pool if c != leaf]
    while True:
        if cur in roots or (is_self_signed(cur) and cur is not leaf):
            return chain, cur, errors
        if cur is leaf and is_self_signed(cur):
            return chain, None, errors
        issuer = next((c for c in candidates + roots if c.subject == cur.issuer and c.fingerprint(hashes.SHA256()) not in seen), None)
        if issuer is None:
            return chain, None, errors
        try:
            cur.verify_directly_issued_by(issuer)
        except Exception:
            errors.append(f"“{issuer.subject.rfc4514_string()}” did not sign “{cur.subject.rfc4514_string()}” (signature check failed)")
            return chain, None, errors
        if not is_ca(issuer):
            errors.append(f"“{issuer.subject.rfc4514_string()}” is not a CA certificate (BasicConstraints CA:FALSE)")
        if issuer.not_valid_after_utc < now():
            errors.append(f"“{issuer.subject.rfc4514_string()}” expired on {issuer.not_valid_after_utc:%Y-%m-%d}")
        seen.add(issuer.fingerprint(hashes.SHA256()))
        if issuer in roots or is_self_signed(issuer):
            return chain, issuer, errors
        chain.append(issuer)
        cur = issuer


def _matches_constraint(name: str, base: str) -> bool:
    name, base = name.lower().rstrip("."), base.lower().rstrip(".")
    if base.startswith("."):
        return name.endswith(base)
    return name == base or name.endswith("." + base)


def check_name_constraints(issuers: list, hostnames: list) -> list:
    """Return the hostnames that an issuer's NameConstraints would forbid."""
    bad = []
    for h in hostnames:
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            ip = None
        for ca in issuers:
            nc = _ext(ca, x509.NameConstraints)
            if not nc:
                continue
            if ip is not None:
                perm = [g.value for g in (nc.permitted_subtrees or []) if isinstance(g, x509.IPAddress)]
                excl = [g.value for g in (nc.excluded_subtrees or []) if isinstance(g, x509.IPAddress)]
                if any(ip in n for n in excl) or (perm and not any(ip in n for n in perm)):
                    bad.append(h)
                    break
            else:
                perm = [g.value for g in (nc.permitted_subtrees or []) if isinstance(g, x509.DNSName)]
                excl = [g.value for g in (nc.excluded_subtrees or []) if isinstance(g, x509.DNSName)]
                if any(_matches_constraint(h, b) for b in excl) or (perm and not any(_matches_constraint(h, b) for b in perm)):
                    bad.append(h)
                    break
    return bad


# ------------------------------------------------------------------ issuing
def _san_list(hostnames):
    out = []
    for h in hostnames:
        h = h.strip()
        if not h:
            continue
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            if not re.fullmatch(r"(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*", h):
                raise PkiError(f"“{h}” is not a valid host name or IP address")
            out.append(x509.DNSName(h.lower()))
    if not out:
        raise PkiError("At least one host name is required")
    return out


def _sign_hash(key):
    return None if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)) else hashes.SHA256()


def issue_server_cert(hostnames: list, days: int, issuer_cert=None, issuer_key=None):
    """Create a new ECDSA P-256 server key and certificate. Self-signed when no issuer."""
    key = ec.generate_private_key(ec.SECP256R1())
    sans_ = _san_list(hostnames)
    cn = next((h for h in hostnames if h.strip()), "adac")[:64]
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Directory Admin Center")])
    start = now() - dt.timedelta(days=1)  # tolerate clocks that are hours off
    end = start + dt.timedelta(days=max(1, int(days)))
    if issuer_cert is not None and end > issuer_cert.not_valid_after_utc:
        end = issuer_cert.not_valid_after_utc  # never outlive the issuing CA
    b = (x509.CertificateBuilder()
         .subject_name(subject)
         .issuer_name(issuer_cert.subject if issuer_cert is not None else subject)
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(start).not_valid_after(end)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False,
                                      data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                      crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
         .add_extension(x509.SubjectAlternativeName(sans_), critical=False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
    if issuer_cert is not None:
        ski = _ext(issuer_cert, x509.SubjectKeyIdentifier)
        aki = (x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski) if ski
               else x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_cert.public_key()))
        b = b.add_extension(aki, critical=False)
    signer = issuer_key if issuer_key is not None else key
    cert = b.sign(signer, _sign_hash(signer))
    return cert, key


# ------------------------------------------------------------------ serialisation
def cert_pem(certs) -> str:
    if not isinstance(certs, (list, tuple)):
        certs = [certs]
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs)


def key_pem(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()
