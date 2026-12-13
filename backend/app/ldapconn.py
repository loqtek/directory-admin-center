"""LDAP connections to domain controllers and a thin, safe wrapper around ldap3."""
import logging
import re
import ssl
import tempfile
import threading
import time

import ldap3
from ldap3 import BASE, LEVEL, SUBTREE, MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE
from ldap3.core.exceptions import LDAPException
from ldap3.protocol.microsoft import security_descriptor_control

from . import adutil

log = logging.getLogger("ldap")

SCOPES = {"base": BASE, "one": LEVEL, "onelevel": LEVEL, "sub": SUBTREE, "subtree": SUBTREE}
OPS = {"add": MODIFY_ADD, "delete": MODIFY_DELETE, "replace": MODIFY_REPLACE}

CTRL_SHOW_DELETED = ("1.2.840.113556.1.4.417", True, None)
CTRL_TREE_DELETE = ("1.2.840.113556.1.4.805", True, None)
CTRL_SHOW_RECYCLED = ("1.2.840.113556.1.4.2064", True, None)
CTRL_PERMISSIVE_MODIFY = ("1.2.840.113556.1.4.1413", False, None)

ROOTDSE_ATTRS = [
    "defaultNamingContext", "configurationNamingContext", "schemaNamingContext", "rootDomainNamingContext",
    "dnsHostName", "serverName", "dsServiceName", "domainFunctionality", "forestFunctionality",
    "domainControllerFunctionality", "highestCommittedUSN", "currentTime", "isSynchronized",
    "isGlobalCatalogReady", "ldapServiceName", "namingContexts", "supportedLDAPVersion",
    "supportedSASLMechanisms",
]


# Attributes holding secrets (LAPS and BitLocker recovery data, password hashes). Domain-account sessions read them
# with their own rights; local and SSO users go through the service account, so they only get them with laps.read.
SECRET_ATTRS = {a.lower() for a in (
    "ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory",
    "msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory", "msFVE-RecoveryPassword",
    "msFVE-KeyPackage", "unicodePwd", "dBCSPwd", "supplementalCredentials", "ntPwdHistory", "lmPwdHistory",
    "msDS-ManagedPassword", "userPassword", "currentValue", "priorValue", "initialAuthIncoming", "initialAuthOutgoing",
    "trustAuthIncoming", "trustAuthOutgoing")}
_ATTR_IN_FILTER = re.compile(r"\(\s*!?\s*([A-Za-z0-9.;-]+?)\s*(?::[^=()]*)?[~<>]?=")


def _attr_name(a: str) -> str:
    return a.split(";", 1)[0].strip().lower()


def _is_oid(a: str) -> bool:
    return bool(re.fullmatch(r"\d+(\.\d+)+", _attr_name(a)))


class LdapError(Exception):
    def __init__(self, message: str, code: int = 0, status: int = 400):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status


class DCUnreachable(LdapError):
    def __init__(self, message):
        super().__init__(message, 0, 503)


_ca_files = {}
_info_cache = {}
_info_lock = threading.Lock()


def _ca_file(pem: str):
    if not pem:
        return None
    if pem not in _ca_files:
        f = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
        f.write(pem)
        f.close()
        _ca_files[pem] = f.name
    return _ca_files[pem]


def make_server(dc: dict) -> ldap3.Server:
    tls = None
    if dc.get("use_ssl") or dc.get("start_tls"):
        tls = ldap3.Tls(
            validate=ssl.CERT_REQUIRED if dc.get("verify_tls") else ssl.CERT_NONE,
            ca_certs_file=_ca_file(dc.get("ca_cert", "")),
            version=ssl.PROTOCOL_TLS_CLIENT,
        )
    return ldap3.Server(dc["host"], port=int(dc.get("port") or (636 if dc.get("use_ssl") else 389)),
                        use_ssl=bool(dc.get("use_ssl")), tls=tls, get_info=ldap3.NONE, connect_timeout=6)


def bind_name(dc: dict, username: str) -> str:
    """Normalise user input into something AD accepts for a simple bind."""
    u = username.strip()
    if "@" in u or u.lower().startswith("cn="):
        return u
    domain = dc.get("domain") or ""
    if "\\" in u:
        _, sam = u.split("\\", 1)
        return f"{sam}@{domain}" if domain else u
    return f"{u}@{domain}" if domain else u


def connect(dc: dict, username: str, password: str) -> ldap3.Connection:
    if not password:
        raise LdapError("Password is required", status=401)
    server = make_server(dc)
    conn = ldap3.Connection(server, user=bind_name(dc, username), password=password,
                            authentication=ldap3.SIMPLE, auto_bind=ldap3.AUTO_BIND_NONE,
                            receive_timeout=30, raise_exceptions=False, read_only=False,
                            return_empty_attributes=False, check_names=False)
    try:
        conn.open()
        if conn.closed:
            raise DCUnreachable(f"Cannot reach {dc['host']}:{dc.get('port')}")
        if dc.get("start_tls") and not dc.get("use_ssl"):
            if not conn.start_tls():
                raise DCUnreachable(f"StartTLS failed on {dc['host']}: {conn.result.get('description')}")
        if not conn.bind():
            msg = conn.result.get("message") or conn.result.get("description") or "bind failed"
            friendly = "Invalid username or password"
            if "data 532" in msg:
                friendly = "Password expired"
            elif "data 533" in msg:
                friendly = "Account disabled"
            elif "data 701" in msg:
                friendly = "Account expired"
            elif "data 773" in msg:
                friendly = "User must reset password before signing in"
            elif "data 775" in msg:
                friendly = "Account locked out"
            elif "strongerAuthRequired" in str(conn.result.get("description")) or "Strong" in msg:
                friendly = "The DC requires TLS. Enable LDAPS (636) or StartTLS for this DC."
            raise LdapError(friendly, conn.result.get("result", 49), 401)
    except LDAPException as e:
        raise DCUnreachable(f"{dc['host']}: {e}")
    except OSError as e:
        raise DCUnreachable(f"{dc['host']}: {e}")
    return conn


def _raise(conn, what=""):
    r = conn.result or {}
    msg = r.get("message") or ""
    desc = r.get("description") or "error"
    text = f"{desc}: {msg}".strip(": ") if msg else desc
    hints = {
        "insufficientAccessRights": "Access denied - your account lacks permission for this change.",
        "unwillingToPerform": "The DC refused the operation (password policy, missing TLS, or protected object).",
        "constraintViolation": "Constraint violation (password policy, duplicate value, or invalid value).",
        "entryAlreadyExists": "An object with that name already exists.",
        "noSuchObject": "Object not found.",
        "notAllowedOnNonLeaf": "The object has child objects. Delete them first or use recursive delete.",
        "objectClassViolation": "Missing or invalid attributes for this object class.",
        "attributeOrValueExists": "That value already exists.",
        "noSuchAttribute": "The attribute or value does not exist on the object.",
    }
    friendly = hints.get(desc)
    raise LdapError(f"{what + ': ' if what else ''}{friendly + ' ' if friendly else ''}({text})",
                    r.get("result", 0), 404 if desc == "noSuchObject" else 400)


def _decode_entry(e: dict) -> dict:
    attrs = {}
    for k, vals in (e.get("raw_attributes") or {}).items():
        if not vals:
            continue
        attrs[k] = [adutil.decode_value(k, v) for v in vals]
    return {"dn": e.get("dn"), "attributes": attrs}


class AD:
    """A bound connection plus naming-context info for one DC."""

    def __init__(self, conn: ldap3.Connection, dc: dict, actor: str = "", actor_type: str = "ad"):
        self.conn = conn
        self.dc = dc
        self.actor = actor
        self.actor_type = actor_type
        self.session = None
        self.info = self._load_info()

    # ----------------------------------------------------------- secrets
    def _hide_secrets(self) -> bool:
        s = self.session
        if s is None or getattr(s, "kind", "") in ("ad", "system"):
            return False
        from . import permissions  # late: permissions imports sessions, which imports this module
        return "laps.read" not in permissions.perms_for(s)

    def _check_request(self, filt, attrs):
        if not self._hide_secrets():
            return False
        names = [_attr_name(m) for m in _ATTR_IN_FILTER.findall(filt or "")] + [_attr_name(a) for a in attrs or []]
        if any(n in SECRET_ATTRS for n in names):
            raise LdapError("Reading passwords and recovery keys needs the 'Read LAPS passwords' permission", status=403)
        if any(_is_oid(n) for n in names):
            raise LdapError("Name attributes by their LDAP name, not by OID", status=403)
        return True

    @staticmethod
    def _strip(entry):
        a = entry.get("attributes") or {}
        for k in [k for k in a if _attr_name(k) in SECRET_ATTRS or _is_oid(k)]:
            a.pop(k, None)
        return entry

    # ----------------------------------------------------------- info
    def _load_info(self):
        key = self.dc.get("id")
        with _info_lock:
            cached = _info_cache.get(key)
        if cached and time.time() - cached["_ts"] < 600:
            return cached
        root = self.rootdse()
        default_nc = adutil.first(root, "defaultNamingContext", "")
        info = {
            "_ts": time.time(),
            "default_nc": default_nc,
            "config_nc": adutil.first(root, "configurationNamingContext", ""),
            "schema_nc": adutil.first(root, "schemaNamingContext", ""),
            "root_nc": adutil.first(root, "rootDomainNamingContext", ""),
            "dns_host": adutil.first(root, "dnsHostName", ""),
            "domain": adutil.dn_to_domain(default_nc),
            "domain_sid": "",
            "netbios": "",
        }
        dom = self.get(default_nc, ["objectSid"])
        if dom:
            info["domain_sid"] = adutil.first(dom, "objectSid", "")
        if info["config_nc"]:
            part = self.search("CN=Partitions," + info["config_nc"],
                               f"(&(objectClass=crossRef)(nCName={adutil.escape_filter(default_nc)}))",
                               attrs=["nETBIOSName"], scope="one")
            if part:
                info["netbios"] = adutil.first(part[0], "nETBIOSName", "")
        with _info_lock:
            _info_cache[key] = info
        return info

    @property
    def base(self):
        return self.info["default_nc"]

    def rootdse(self, attrs=None):
        ok = self.conn.search("", "(objectClass=*)", BASE, attributes=attrs or ROOTDSE_ATTRS)
        if not ok or not self.conn.response:
            return {"dn": "", "attributes": {}}
        return _decode_entry(self.conn.response[0])

    # ----------------------------------------------------------- read
    def search(self, base, filt="(objectClass=*)", attrs=None, scope="sub", limit=5000, controls=None,
               page_size=500):
        attrs = attrs or ["*"]
        hide = self._check_request(filt, attrs)
        results = []
        cookie = None
        while True:
            try:
                ok = self.conn.search(base, filt, SCOPES.get(scope, SUBTREE), attributes=attrs,
                                      paged_size=page_size, paged_cookie=cookie, controls=controls)
            except LDAPException as e:
                raise LdapError(f"Search failed: {e}")
            if not ok and self.conn.result.get("description") not in ("success", "sizeLimitExceeded"):
                if self.conn.result.get("description") == "noSuchObject":
                    return []
                _raise(self.conn, "Search failed")
            for e in self.conn.response or []:
                if e.get("type") == "searchResEntry":
                    results.append(self._strip(_decode_entry(e)) if hide else _decode_entry(e))
            if len(results) >= limit:
                return results[:limit]
            try:
                cookie = self.conn.result["controls"]["1.2.840.113556.1.4.319"]["value"]["cookie"]
            except (KeyError, TypeError):
                cookie = None
            if not cookie:
                return results

    def get(self, dn, attrs=None, controls=None):
        hide = self._check_request("", attrs)
        try:
            ok = self.conn.search(dn, "(objectClass=*)", BASE, attributes=attrs or ["*"], controls=controls)
        except LDAPException as e:
            raise LdapError(f"Read failed: {e}")
        if not ok:
            if self.conn.result.get("description") == "noSuchObject":
                return None
            _raise(self.conn, "Read failed")
        for e in self.conn.response or []:
            if e.get("type") == "searchResEntry":
                return self._strip(_decode_entry(e)) if hide else _decode_entry(e)
        return None

    def get_sd(self, dn, flags=0x07):
        ok = self.conn.search(dn, "(objectClass=*)", BASE, attributes=["nTSecurityDescriptor"],
                              controls=security_descriptor_control(sdflags=flags))
        if not ok or not self.conn.response:
            _raise(self.conn, "Read security descriptor failed")
        vals = self.conn.response[0].get("raw_attributes", {}).get("nTSecurityDescriptor") or []
        return vals[0] if vals else None

    def set_sd(self, dn, blob: bytes, flags=0x04):
        ok = self.conn.modify(dn, {"nTSecurityDescriptor": [(MODIFY_REPLACE, [blob])]},
                              controls=security_descriptor_control(sdflags=flags))
        if not ok:
            _raise(self.conn, "Write security descriptor failed")

    def find_by_sid(self, sid):
        r = self.search(self.base, f"(objectSid={adutil.sid_ldap_escape(sid)})",
                        attrs=["distinguishedName", "sAMAccountName", "objectClass", "name"], limit=1)
        return r[0] if r else None

    # ----------------------------------------------------------- write
    def add(self, dn, object_class, attrs):
        clean = {}
        for k, v in attrs.items():
            if v is None or v == "" or v == []:
                continue
            vals = v if isinstance(v, list) else [v]
            clean[k] = [adutil.encode_value(k, x) for x in vals]
        try:
            ok = self.conn.add(dn, object_class, clean)
        except LDAPException as e:
            raise LdapError(f"Create failed: {e}")
        if not ok:
            _raise(self.conn, "Create failed")

    def modify(self, dn, changes: dict, controls=None):
        """changes: {attr: (op, [values])} or {attr: [(op, [values]), ...]}"""
        mods = {}
        for attr, spec in changes.items():
            specs = spec if isinstance(spec, list) else [spec]
            out = []
            for op, vals in specs:
                if vals is None:
                    vals = []
                if not isinstance(vals, list):
                    vals = [vals]
                vals = [adutil.encode_value(attr, x) for x in vals if x is not None and x != ""]
                if op == "replace" and not vals:
                    out.append((MODIFY_REPLACE, []))
                else:
                    out.append((OPS[op], vals))
            mods[attr] = out
        if not mods:
            return
        try:
            ok = self.conn.modify(dn, mods, controls=controls)
        except LDAPException as e:
            raise LdapError(f"Modify failed: {e}")
        if not ok:
            _raise(self.conn, "Modify failed")

    def delete(self, dn, recursive=False):
        try:
            ok = self.conn.delete(dn, controls=[CTRL_TREE_DELETE] if recursive else None)
        except LDAPException as e:
            raise LdapError(f"Delete failed: {e}")
        if not ok:
            _raise(self.conn, "Delete failed")

    def rename(self, dn, new_rdn, new_parent=None):
        try:
            ok = self.conn.modify_dn(dn, new_rdn, new_superior=new_parent)
        except LDAPException as e:
            raise LdapError(f"Rename/move failed: {e}")
        if not ok:
            _raise(self.conn, "Rename/move failed")

    def set_password(self, dn, password):
        if not (self.dc.get("use_ssl") or self.dc.get("start_tls")):
            raise LdapError("Password changes require LDAPS or StartTLS on this DC")
        value = ('"%s"' % password).encode("utf-16-le")
        ok = self.conn.modify(dn, {"unicodePwd": [(MODIFY_REPLACE, [value])]})
        if not ok:
            _raise(self.conn, "Set password failed")

    def close(self):
        try:
            self.conn.unbind()
        except Exception:
            pass


def invalidate_info(dc_id=None):
    with _info_lock:
        if dc_id is None:
            _info_cache.clear()
        else:
            _info_cache.pop(dc_id, None)


def probe(dc: dict) -> dict:
    """Anonymous rootDSE probe used for health checks (no credentials)."""
    t0 = time.time()
    try:
        server = make_server(dc)
        conn = ldap3.Connection(server, auto_bind=ldap3.AUTO_BIND_NONE, receive_timeout=8,
                                raise_exceptions=False)
        conn.open()
        if conn.closed:
            return {"ok": False, "error": "unreachable", "latency_ms": None}
        if dc.get("start_tls") and not dc.get("use_ssl"):
            conn.start_tls()
        conn.search("", "(objectClass=*)", BASE, attributes=ROOTDSE_ATTRS)
        root = _decode_entry(conn.response[0]) if conn.response else {"attributes": {}}
        conn.unbind()
        return {"ok": True, "latency_ms": int((time.time() - t0) * 1000), "rootdse": root["attributes"]}
    except Exception as e:  # noqa
        return {"ok": False, "error": str(e), "latency_ms": None}
