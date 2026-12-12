"""Group Policy file formats: Registry.pol (PReg), GPT.INI versioning, CSE extension names."""
import re
import struct

REG_TYPES = {0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD",
             5: "REG_DWORD_BIG_ENDIAN", 7: "REG_MULTI_SZ", 11: "REG_QWORD"}
REG_TYPE_IDS = {v: k for k, v in REG_TYPES.items()}

# Client-side extension + snap-in tool GUIDs written to gPC{Machine,User}ExtensionNames
CSE_REGISTRY = "{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"
TOOL_REGISTRY_MACHINE = "{0F6B957D-509E-11D1-A7CC-0000F87571E3}"
TOOL_REGISTRY_USER = "{0F6B957E-509E-11D1-A7CC-0000F87571E3}"
CSE_SECURITY = "{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"
TOOL_SECURITY = "{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}"
CSE_SCRIPTS = "{42B5FAAE-6536-11D2-AE5A-0000F87571E3}"
TOOL_SCRIPTS_MACHINE = "{40B6664F-4972-11D1-A7CA-0000F87571E3}"
TOOL_SCRIPTS_USER = "{40B66650-4972-11D1-A7CA-0000F87571E3}"
# Group Policy Preferences: each has its own CSE; GPMC also lists the editor tools under the null CSE
CSE_NULL = "{00000000-0000-0000-0000-000000000000}"
CSE_GPP_DRIVES = "{5794DAFD-BE60-433F-88A2-1A31939AC01F}"
TOOL_GPP_DRIVES = "{2EA1A81B-48E5-45E9-8BB7-A6E3AC170006}"
CSE_GPP_PRINTERS = "{BC75B1ED-5833-4858-9BB8-CBF0B166DF9D}"
TOOL_GPP_PRINTERS = "{A8C42CEA-CDB8-4388-97F4-5831F933DA84}"
CSE_GPP_GROUPS = "{17D89FEC-5C44-4972-B12D-241CAEF74509}"
TOOL_GPP_GROUPS = "{79F92669-4224-476C-9C5C-6EFB4D87DF4A}"

KNOWN_FILES = {
    "user/preferences/drives/drives.xml": ("user", CSE_GPP_DRIVES, TOOL_GPP_DRIVES),
    "user/preferences/printers/printers.xml": ("user", CSE_GPP_PRINTERS, TOOL_GPP_PRINTERS),
    "machine/preferences/groups/groups.xml": ("machine", CSE_GPP_GROUPS, TOOL_GPP_GROUPS),
    "machine/registry.pol": ("machine", CSE_REGISTRY, TOOL_REGISTRY_MACHINE),
    "user/registry.pol": ("user", CSE_REGISTRY, TOOL_REGISTRY_USER),
    "machine/microsoft/windows nt/secedit/gpttmpl.inf": ("machine", CSE_SECURITY, TOOL_SECURITY),
    "machine/scripts/scripts.ini": ("machine", CSE_SCRIPTS, TOOL_SCRIPTS_MACHINE),
    "machine/scripts/psscripts.ini": ("machine", CSE_SCRIPTS, TOOL_SCRIPTS_MACHINE),
    "user/scripts/scripts.ini": ("user", CSE_SCRIPTS, TOOL_SCRIPTS_USER),
    "user/scripts/psscripts.ini": ("user", CSE_SCRIPTS, TOOL_SCRIPTS_USER),
}


def _read_wstr(b: bytes, p: int):
    end = p
    while end + 1 < len(b) and b[end:end + 2] != b"\x00\x00":
        end += 2
    return b[p:end].decode("utf-16-le"), end + 2


def parse_pol(b: bytes):
    if not b:
        return []
    if b[:4] != b"PReg":
        raise ValueError("Not a Registry.pol file")
    p = 8
    out = []
    LB, RB = "[".encode("utf-16-le"), "]".encode("utf-16-le")
    while p < len(b):
        if b[p:p + 2] != LB:
            break
        p += 2
        key, p = _read_wstr(b, p)
        p += 2  # ;
        value, p = _read_wstr(b, p)
        p += 2
        rtype = struct.unpack_from("<I", b, p)[0]
        p += 4 + 2
        size = struct.unpack_from("<I", b, p)[0]
        p += 4 + 2
        data = b[p:p + size]
        p += size
        if b[p:p + 2] == RB:
            p += 2
        out.append({"key": key, "value": value, "type": REG_TYPES.get(rtype, str(rtype)),
                    "data": _decode_data(rtype, data)})
    return out


def _decode_data(t, d: bytes):
    if t in (1, 2):
        return d.decode("utf-16-le").rstrip("\x00")
    if t == 4 and len(d) >= 4:
        return struct.unpack("<I", d[:4])[0]
    if t == 5 and len(d) >= 4:
        return struct.unpack(">I", d[:4])[0]
    if t == 11 and len(d) >= 8:
        return struct.unpack("<Q", d[:8])[0]
    if t == 7:
        return [s for s in d.decode("utf-16-le").split("\x00") if s]
    return d.hex()


def _encode_data(t, v) -> bytes:
    if t in (1, 2):
        return (str(v) + "\x00").encode("utf-16-le")
    if t == 4:
        return struct.pack("<I", int(v) & 0xFFFFFFFF)
    if t == 5:
        return struct.pack(">I", int(v) & 0xFFFFFFFF)
    if t == 11:
        return struct.pack("<Q", int(v))
    if t == 7:
        items = v if isinstance(v, list) else str(v).split("\n")
        return ("\x00".join(items) + "\x00\x00").encode("utf-16-le")
    if t == 0:
        return b""
    return bytes.fromhex(str(v))


def build_pol(entries) -> bytes:
    out = b"PReg" + struct.pack("<I", 1)
    w = lambda s: s.encode("utf-16-le")
    for e in entries:
        t = REG_TYPE_IDS.get(e["type"], 1) if isinstance(e["type"], str) else int(e["type"])
        data = _encode_data(t, e.get("data", ""))
        out += (w("[") + w(e["key"] + "\x00") + w(";") + w(e.get("value", "") + "\x00") + w(";")
                + struct.pack("<I", t) + w(";") + struct.pack("<I", len(data)) + w(";") + data + w("]"))
    return out


def read_gpt_version(text: str) -> int:
    m = re.search(r"^\s*Version\s*=\s*(\d+)", text, re.M | re.I)
    return int(m.group(1)) if m else 0


def bump_version(version: int, scope: str) -> int:
    user, machine = version >> 16, version & 0xFFFF
    if scope == "user":
        user = (user + 1) & 0xFFFF
    else:
        machine = (machine + 1) & 0xFFFF
    return (user << 16) | machine


def write_gpt_version(text: str, version: int) -> str:
    if re.search(r"^\s*Version\s*=", text, re.M | re.I):
        return re.sub(r"^(\s*Version\s*=\s*)\d+", lambda m: m.group(1) + str(version), text, flags=re.M | re.I)
    if "[General]" not in text:
        text = "[General]\r\n" + text
    return text.replace("[General]", f"[General]\r\nVersion={version}", 1)


def merge_extension(value: str, cse: str, tool: str) -> str:
    """gPC*ExtensionNames: concatenated "[{CSE}{tool}...]" blocks, sorted by GUID."""
    blocks = {}
    for blk in re.findall(r"\[([^\]]*)\]", value or ""):
        guids = re.findall(r"\{[0-9A-Fa-f-]+\}", blk)
        if guids:
            blocks[guids[0].upper()] = set(g.upper() for g in guids[1:])
    blocks.setdefault(cse.upper(), set()).add(tool.upper())
    return "".join("[" + c + "".join(sorted(blocks[c])) + "]" for c in sorted(blocks))
