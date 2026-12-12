"""Active Directory value helpers: SIDs, GUIDs, FILETIME, UAC flags, value decoding."""
import base64
import datetime as dt
import re
import struct
import uuid

# ---------------------------------------------------------------- UAC flags
UAC = {
    "SCRIPT": 0x0001,
    "ACCOUNTDISABLE": 0x0002,
    "HOMEDIR_REQUIRED": 0x0008,
    "LOCKOUT": 0x0010,
    "PASSWD_NOTREQD": 0x0020,
    "PASSWD_CANT_CHANGE": 0x0040,
    "ENCRYPTED_TEXT_PWD_ALLOWED": 0x0080,
    "TEMP_DUPLICATE_ACCOUNT": 0x0100,
    "NORMAL_ACCOUNT": 0x0200,
    "INTERDOMAIN_TRUST_ACCOUNT": 0x0800,
    "WORKSTATION_TRUST_ACCOUNT": 0x1000,
    "SERVER_TRUST_ACCOUNT": 0x2000,
    "DONT_EXPIRE_PASSWORD": 0x10000,
    "MNS_LOGON_ACCOUNT": 0x20000,
    "SMARTCARD_REQUIRED": 0x40000,
    "TRUSTED_FOR_DELEGATION": 0x80000,
    "NOT_DELEGATED": 0x100000,
    "USE_DES_KEY_ONLY": 0x200000,
    "DONT_REQ_PREAUTH": 0x400000,
    "PASSWORD_EXPIRED": 0x800000,
    "TRUSTED_TO_AUTH_FOR_DELEGATION": 0x1000000,
    "PARTIAL_SECRETS_ACCOUNT": 0x4000000,
}

GROUP_TYPE = {
    "BUILTIN_LOCAL": 0x00000001,
    "GLOBAL": 0x00000002,
    "DOMAIN_LOCAL": 0x00000004,
    "UNIVERSAL": 0x00000008,
    "SECURITY": 0x80000000,
}

NEVER_EXPIRES = (0, 0x7FFFFFFFFFFFFFFF)

# Attributes whose values are binary and must never be decoded as text.
BINARY_ATTRS = {
    "objectguid", "objectsid", "tokengroups", "tokengroupsglobalanduniversal", "sidhistory",
    "ntsecuritydescriptor", "thumbnailphoto", "jpegphoto", "usercertificate", "cacertificate",
    "msexchmailboxguid", "msexchmailboxsecuritydescriptor", "logonhours", "securityidentifier",
    "dnsrecord", "repsfrom", "repsto", "replupdatevector", "schemaidguid", "attributesecurityguid",
    "msds-generationid", "msds-managedpasswordid", "msds-allowedtoactonbehalfofotheridentity",
    "msds-keycredentiallink", "usersmimecertificate", "msds-revealedusers", "partialattributeset",
    "objectclasscategory", "invocationid", "msds-trustforesttrustinfo", "trustauthincoming",
    "trustauthoutgoing", "pekList".lower(), "msfve-recoveryguid", "msfve-volumeguid", "mstpm-ownerinformation",
    "msds-cloudanchor", "mslaps-encryptedpassword", "mslaps-encryptedpasswordhistory",
    "mslaps-encrypteddsrmpassword", "currentvalue", "dbcspwd", "unicodepwd", "ntpwdhistory", "lmpwdhistory",
    "supplementalcredentials", "priorvalue", "initialauthincoming", "initialauthoutgoing", "dnsproperty",
    "auditingpolicy", "msds-supportedencryptiontypes_bin", "replpropertymetadata",
}

FILETIME_ATTRS = {
    "pwdlastset", "lastlogon", "lastlogontimestamp", "accountexpires", "lockouttime", "badpasswordtime",
    "lastlogoff", "msds-userpasswordexpirytimecomputed", "creationtime",
}

INTERVAL_ATTRS = {"maxpwdage", "minpwdage", "lockoutduration", "lockoutobservationwindow",
                  "msds-maximumpasswordage", "msds-minimumpasswordage", "msds-lockoutduration",
                  "msds-lockoutobservationwindow", "forcelogoff"}


def sid_to_str(b: bytes) -> str:
    if not b or len(b) < 8:
        return ""
    rev = b[0]
    count = b[1]
    auth = int.from_bytes(b[2:8], "big")
    subs = struct.unpack("<" + "I" * count, b[8:8 + 4 * count])
    return "S-%d-%d" % (rev, auth) + "".join("-%d" % s for s in subs)


def sid_to_bytes(sid: str) -> bytes:
    parts = sid.strip().upper().split("-")
    if parts[0] != "S":
        raise ValueError("bad SID " + sid)
    rev = int(parts[1])
    auth = int(parts[2])
    subs = [int(x) for x in parts[3:]]
    return bytes([rev, len(subs)]) + auth.to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subs)


def sid_ldap_escape(sid: str) -> str:
    return "".join("\\%02x" % c for c in sid_to_bytes(sid))


def guid_to_str(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=b))


def guid_ldap_escape(guid: str) -> str:
    return "".join("\\%02x" % c for c in uuid.UUID(guid).bytes_le)


def filetime_to_iso(v):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return None
    if v in NEVER_EXPIRES or v < 0:
        return None
    try:
        return (dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=v // 10)).isoformat()
    except OverflowError:
        return None


def iso_to_filetime(iso: str) -> int:
    d = dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    delta = d - dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10


def now_filetime() -> int:
    return iso_to_filetime(dt.datetime.now(dt.timezone.utc).isoformat())


def gentime_to_iso(v: str):
    m = re.match(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})", v or "")
    if not m:
        return None
    return dt.datetime(*map(int, m.groups()), tzinfo=dt.timezone.utc).isoformat()


def interval_to_seconds(v) -> int:
    """AD negative 100ns intervals (e.g. maxPwdAge) to positive seconds."""
    try:
        v = int(v)
    except (TypeError, ValueError):
        return 0
    if v == -0x8000000000000000:
        return 0  # "never"
    return abs(v) // 10_000_000


def seconds_to_interval(s: int) -> int:
    return -int(s) * 10_000_000


def decode_value(attr: str, raw: bytes):
    """Decode one raw LDAP value into JSON-friendly form."""
    a = attr.lower()
    if a in ("objectguid", "schemaidguid", "attributesecurityguid", "invocationid", "msexchmailboxguid",
             "msfve-recoveryguid", "msfve-volumeguid") and len(raw) == 16:
        return guid_to_str(raw)
    if a in ("objectsid", "tokengroups", "sidhistory", "securityidentifier",
             "tokengroupsglobalanduniversal"):
        return sid_to_str(raw)
    if a in BINARY_ATTRS:
        return {"$binary": base64.b64encode(raw).decode()}
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return {"$binary": base64.b64encode(raw).decode()}


def encode_value(attr: str, v):
    """Encode a JSON value from the UI into something ldap3 can send."""
    if isinstance(v, dict) and "$binary" in v:
        return base64.b64decode(v["$binary"])
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    a = attr.lower()
    if a in ("objectsid", "securityidentifier", "sidhistory") and isinstance(v, str) and v.upper().startswith("S-"):
        return sid_to_bytes(v)
    return str(v)


def first(entry: dict, attr: str, default=None):
    vals = entry.get("attributes", {}).get(attr)
    if vals is None:
        # case-insensitive fallback
        for k, vv in entry.get("attributes", {}).items():
            if k.lower() == attr.lower():
                vals = vv
                break
    if not vals:
        return default
    return vals[0]


def rdn_value(dn: str) -> str:
    return parse_dn(dn)[0][1] if dn else ""


def parent_dn(dn: str) -> str:
    parts = split_dn(dn)
    return ",".join(parts[1:])


def split_dn(dn: str):
    """Split a DN into RDN strings honouring backslash escapes."""
    out, cur, esc = [], "", False
    for ch in dn:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            cur += ch
            esc = True
        elif ch == ",":
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def parse_dn(dn: str):
    res = []
    for rdn in split_dn(dn):
        k, _, v = rdn.partition("=")
        res.append((k.strip(), unescape_rdn(v.strip())))
    return res


def unescape_rdn(v: str) -> str:
    def rep(m):
        s = m.group(1)
        if len(s) == 2 and all(c in "0123456789abcdefABCDEF" for c in s):
            return bytes.fromhex(s).decode("latin-1")
        return s
    return re.sub(r"\\([0-9a-fA-F]{2}|.)", rep, v)


def escape_rdn(v: str) -> str:
    out = ""
    for i, ch in enumerate(v):
        if ch in ',+"\\<>;=' or (ch == "#" and i == 0) or (ch == " " and (i == 0 or i == len(v) - 1)):
            out += "\\" + ch
        else:
            out += ch
    return out


def escape_filter(v: str) -> str:
    return (v.replace("\\", "\\5c").replace("*", "\\2a").replace("(", "\\28")
            .replace(")", "\\29").replace("\x00", "\\00"))


def dn_to_domain(dn: str) -> str:
    return ".".join(v for k, v in parse_dn(dn) if k.upper() == "DC")


def domain_to_dn(domain: str) -> str:
    return ",".join("DC=" + p for p in domain.split(".") if p)


# --------------------------------------------------------------- gPLink
GPLINK_RE = re.compile(r"\[LDAP://([^;\]]+);(\d+)\]", re.I)


def parse_gplink(value: str):
    """Returns links in precedence order (first = highest precedence)."""
    links = []
    for m in GPLINK_RE.finditer(value or ""):
        opts = int(m.group(2))
        links.append({"dn": m.group(1), "disabled": bool(opts & 1), "enforced": bool(opts & 2)})
    # gPLink stores lowest precedence first; the last entry wins
    links.reverse()
    return links


def build_gplink(links) -> str:
    parts = []
    for l in reversed(links):
        opts = (1 if l.get("disabled") else 0) | (2 if l.get("enforced") else 0)
        parts.append("[LDAP://%s;%d]" % (l["dn"], opts))
    return "".join(parts)
