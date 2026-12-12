"""Parse and serialize self-relative Windows security descriptors (nTSecurityDescriptor)."""
import struct
import uuid

from .adutil import sid_to_bytes, sid_to_str

SE_DACL_PRESENT = 0x0004
SE_SACL_PRESENT = 0x0010
SE_DACL_PROTECTED = 0x1000
SE_SELF_RELATIVE = 0x8000

ACE_TYPES = {0: "allow", 1: "deny", 2: "audit", 5: "allow_object", 6: "deny_object", 7: "audit_object"}
ACE_TYPE_IDS = {v: k for k, v in ACE_TYPES.items()}

ACE_FLAGS = {
    "OBJECT_INHERIT": 0x01, "CONTAINER_INHERIT": 0x02, "NO_PROPAGATE_INHERIT": 0x04,
    "INHERIT_ONLY": 0x08, "INHERITED": 0x10, "SUCCESSFUL_ACCESS": 0x40, "FAILED_ACCESS": 0x80,
}

RIGHTS = {
    "CREATE_CHILD": 0x1, "DELETE_CHILD": 0x2, "LIST_CHILDREN": 0x4, "SELF": 0x8, "READ_PROPERTY": 0x10,
    "WRITE_PROPERTY": 0x20, "DELETE_TREE": 0x40, "LIST_OBJECT": 0x80, "CONTROL_ACCESS": 0x100,
    "DELETE": 0x10000, "READ_CONTROL": 0x20000, "WRITE_DAC": 0x40000, "WRITE_OWNER": 0x80000,
    "GENERIC_ALL": 0x10000000, "GENERIC_EXECUTE": 0x20000000, "GENERIC_WRITE": 0x40000000,
    "GENERIC_READ": 0x80000000,
}
FULL_CONTROL = 0xF01FF
GENERIC_READ_DS = 0x20094
GENERIC_WRITE_DS = 0x20028

WELL_KNOWN_SIDS = {
    "S-1-0-0": "NULL SID", "S-1-1-0": "Everyone", "S-1-3-0": "CREATOR OWNER", "S-1-3-1": "CREATOR GROUP",
    "S-1-5-2": "NETWORK", "S-1-5-4": "INTERACTIVE", "S-1-5-7": "ANONYMOUS LOGON",
    "S-1-5-9": "ENTERPRISE DOMAIN CONTROLLERS", "S-1-5-10": "SELF", "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE",
    "S-1-5-32-544": "BUILTIN\\Administrators", "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-546": "BUILTIN\\Guests", "S-1-5-32-548": "BUILTIN\\Account Operators",
    "S-1-5-32-549": "BUILTIN\\Server Operators", "S-1-5-32-550": "BUILTIN\\Print Operators",
    "S-1-5-32-551": "BUILTIN\\Backup Operators", "S-1-5-32-554": "BUILTIN\\Pre-Windows 2000 Compatible Access",
    "S-1-5-32-557": "BUILTIN\\Incoming Forest Trust Builders",
    "S-1-5-32-560": "BUILTIN\\Windows Authorization Access Group",
    "S-1-5-32-561": "BUILTIN\\Terminal Server License Servers",
}

# A small set of frequently seen schema / extended-right GUIDs. Anything else is
# resolved from the schema and Extended-Rights container at runtime.
KNOWN_GUIDS = {
    "bf967aba-0de6-11d0-a285-00aa003049e2": "user",
    "bf967a9c-0de6-11d0-a285-00aa003049e2": "group",
    "bf967a86-0de6-11d0-a285-00aa003049e2": "computer",
    "bf967aa5-0de6-11d0-a285-00aa003049e2": "organizationalUnit",
    "5cb41ed0-0e4c-11d0-a286-00aa003049e2": "contact",
    "4828cc14-1437-45bc-9b07-ad6f015e5f28": "inetOrgPerson",
    "00299570-246d-11d0-a768-00aa006e0529": "Reset Password",
    "ab721a53-1e2f-11d0-9819-00aa0040529b": "Change Password",
    "bf9679c0-0de6-11d0-a285-00aa003049e2": "member",
    "4c164200-20c0-11d0-a768-00aa006e0529": "Account Restrictions",
    "5f202010-79a5-11d0-9020-00c04fc2d4cf": "Logon Information",
    "bc0ac240-79a9-11d0-9020-00c04fc2d4cf": "Group Membership",
    "77b5b886-944a-11d1-aebd-0000f80367c1": "Personal Information",
    "e45795b2-9455-11d1-aebd-0000f80367c1": "Phone and Mail Options",
    "e45795b3-9455-11d1-aebd-0000f80367c1": "Web Information",
    "59ba2f42-79a2-11d0-9020-00c04fc2d3cf": "General Information",
    "037088f8-0ae1-11d2-b422-00a0c968f939": "Remote Access Information",
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "Replicating Directory Changes",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "Replicating Directory Changes All",
    "72e39547-7b18-11d1-adef-00c04fd8d5cd": "Validated write to DNS host name",
    "f3a64788-5306-11d1-a9c5-0000f80367c1": "Validated write to service principal name",
    "bf967950-0de6-11d0-a285-00aa003049e2": "description",
    "f30e3bbe-9ff0-11d1-b603-0000f80367c1": "gPLink",
    "f30e3bbf-9ff0-11d1-b603-0000f80367c1": "gPOptions",
}


def _guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=b))


def _sid_len(b: bytes, off: int) -> int:
    return 8 + 4 * b[off + 1]


def parse_acl(b: bytes, off: int):
    rev, _, size, count, _ = struct.unpack_from("<BBHHH", b, off)
    aces = []
    p = off + 8
    for _ in range(count):
        atype, aflags, asize = struct.unpack_from("<BBH", b, p)
        body = b[p + 4:p + asize]
        ace = {"type": ACE_TYPES.get(atype, "raw"), "type_id": atype, "flags": aflags}
        if atype in (0, 1, 2):
            ace["mask"] = struct.unpack_from("<I", body, 0)[0]
            ace["sid"] = sid_to_str(body[4:4 + _sid_len(body, 4)])
        elif atype in (5, 6, 7):
            mask, oflags = struct.unpack_from("<II", body, 0)
            q = 8
            ace["mask"] = mask
            ace["object_type"] = None
            ace["inherited_object_type"] = None
            if oflags & 1:
                ace["object_type"] = _guid(body[q:q + 16])
                q += 16
            if oflags & 2:
                ace["inherited_object_type"] = _guid(body[q:q + 16])
                q += 16
            ace["sid"] = sid_to_str(body[q:q + _sid_len(body, q)])
        else:
            ace["raw"] = b[p:p + asize].hex()
        aces.append(ace)
        p += asize
    return {"revision": rev, "aces": aces}


def parse(b: bytes) -> dict:
    rev, _, control, o_owner, o_group, o_sacl, o_dacl = struct.unpack_from("<BBHIIII", b, 0)
    sd = {"revision": rev, "control": control, "owner": None, "group": None, "sacl": None, "dacl": None}
    if o_owner:
        sd["owner"] = sid_to_str(b[o_owner:o_owner + _sid_len(b, o_owner)])
    if o_group:
        sd["group"] = sid_to_str(b[o_group:o_group + _sid_len(b, o_group)])
    if o_sacl and control & SE_SACL_PRESENT:
        sd["sacl"] = parse_acl(b, o_sacl)
    if o_dacl and control & SE_DACL_PRESENT:
        sd["dacl"] = parse_acl(b, o_dacl)
    return sd


def _ser_ace(ace: dict) -> bytes:
    if ace.get("raw"):
        return bytes.fromhex(ace["raw"])
    atype = ace.get("type_id", ACE_TYPE_IDS.get(ace["type"]))
    sid = sid_to_bytes(ace["sid"])
    if atype in (0, 1, 2):
        body = struct.pack("<I", ace["mask"] & 0xFFFFFFFF) + sid
    else:
        oflags = 0
        extra = b""
        if ace.get("object_type"):
            oflags |= 1
            extra += uuid.UUID(ace["object_type"]).bytes_le
        if ace.get("inherited_object_type"):
            oflags |= 2
            extra += uuid.UUID(ace["inherited_object_type"]).bytes_le
        body = struct.pack("<II", ace["mask"] & 0xFFFFFFFF, oflags) + extra + sid
    return struct.pack("<BBH", atype, ace.get("flags", 0) & 0xFF, 4 + len(body)) + body


def _ser_acl(acl: dict) -> bytes:
    aces = b"".join(_ser_ace(a) for a in acl["aces"])
    rev = acl.get("revision", 4)
    # object ACEs require revision 4
    if any(a.get("type_id", ACE_TYPE_IDS.get(a["type"], 0)) in (5, 6, 7) for a in acl["aces"]):
        rev = max(rev, 4)
    return struct.pack("<BBHHH", rev, 0, 8 + len(aces), len(acl["aces"]), 0) + aces


def serialize(sd: dict) -> bytes:
    control = (sd.get("control", 0) | SE_SELF_RELATIVE)
    body = b""
    offs = {"owner": 0, "group": 0, "sacl": 0, "dacl": 0}
    cursor = 20
    for key in ("sacl", "dacl"):
        if sd.get(key) is not None:
            blob = _ser_acl(sd[key])
            offs[key] = cursor
            body += blob
            cursor += len(blob)
    control = control | SE_DACL_PRESENT if sd.get("dacl") is not None else control & ~SE_DACL_PRESENT
    control = control | SE_SACL_PRESENT if sd.get("sacl") is not None else control & ~SE_SACL_PRESENT
    for key in ("owner", "group"):
        if sd.get(key):
            blob = sid_to_bytes(sd[key])
            offs[key] = cursor
            body += blob
            cursor += len(blob)
    header = struct.pack("<BBHIIII", sd.get("revision", 1), 0, control & 0xFFFF,
                         offs["owner"], offs["group"], offs["sacl"], offs["dacl"])
    return header + body


def ldapmask2filemask(ldm: int) -> int:
    """DS access mask -> file access mask (same mapping as Samba's ntacls.ldapmask2filemask)."""
    sync, list_dir, read_attr, read_ea, read_data, execute = 0x100000, 0x1, 0x80, 0x8, 0x1, 0x20
    write_data, append, write_ea, write_attr, add_file, add_subdir, delete_child = 0x2, 0x4, 0x10, 0x100, 0x2, 0x4, 0x40
    mask = ldm & 0x001F0000  # standard rights
    if ldm & 0x10 and ldm & 0x4:  # READ_PROPERTY + LIST_CHILDREN
        mask |= sync | list_dir | read_attr | read_ea | read_data | execute
    if ldm & 0x20:  # WRITE_PROPERTY
        mask |= sync | write_data | append | write_ea | write_attr | add_file | add_subdir
    if ldm & 0x1:  # CREATE_CHILD
        mask |= add_subdir | add_file
    if ldm & 0x2:  # DELETE_CHILD
        mask |= delete_child
    return mask


def dsacl2fsacl(ds: dict) -> dict:
    """The file-system ACL a GPO's SYSVOL folder should carry, derived from the GPC object's
    security descriptor (port of Samba's ntacls.dsacl2fsacl, which GPMC mirrors)."""
    aces = []
    for a in (ds.get("dacl") or {}).get("aces", []):
        if a.get("type_id") in (0, 5) and a.get("sid") != "S-1-5-32-554":  # allow ACEs, not Pre-Win2000
            n = dict(a)
            n["flags"] = a["flags"] | 0x01 | 0x02  # object + container inherit
            if a.get("sid") == "S-1-3-0":  # CREATOR OWNER only makes sense on children
                n["flags"] |= 0x08
            n["mask"] = ldapmask2filemask(a["mask"])
            aces.append(n)
    return {"revision": ds.get("revision", 1), "control": ds.get("control", 0), "owner": ds.get("owner"),
            "group": ds.get("group"), "sacl": None,
            "dacl": {"revision": (ds.get("dacl") or {}).get("revision", 4), "aces": aces}}


def mask_names(mask: int):
    if mask & FULL_CONTROL == FULL_CONTROL:
        return ["FULL_CONTROL"]
    return [n for n, v in RIGHTS.items() if mask & v]


def flag_names(flags: int):
    return [n for n, v in ACE_FLAGS.items() if flags & v]


def is_protected_from_deletion(sd: dict) -> bool:
    for a in (sd.get("dacl") or {}).get("aces", []):
        if a["type"] == "deny" and a["sid"] == "S-1-1-0" and a["mask"] & 0x10040 == 0x10040 \
                and not a["flags"] & ACE_FLAGS["INHERITED"]:
            return True
    return False


def set_protected_from_deletion(sd: dict, protect: bool) -> dict:
    dacl = sd.setdefault("dacl", {"revision": 4, "aces": []}) or {"revision": 4, "aces": []}
    sd["dacl"] = dacl
    aces = [a for a in dacl["aces"]
            if not (a["type"] == "deny" and a["sid"] == "S-1-1-0" and a["mask"] & 0x10040
                    and not a["flags"] & ACE_FLAGS["INHERITED"])]
    if protect:
        aces.insert(0, {"type": "deny", "type_id": 1, "flags": 0, "mask": 0x10040, "sid": "S-1-1-0"})
    dacl["aces"] = aces
    return sd


def canonicalize(aces):
    """Explicit deny, explicit allow, then inherited (original order kept)."""
    inherited = [a for a in aces if a.get("flags", 0) & ACE_FLAGS["INHERITED"]]
    explicit = [a for a in aces if not a.get("flags", 0) & ACE_FLAGS["INHERITED"]]
    deny = [a for a in explicit if a["type"] in ("deny", "deny_object")]
    other = [a for a in explicit if a["type"] not in ("deny", "deny_object")]
    return deny + other + inherited
