"""AD configuration snapshots: capture, store, compare and selectively restore.

A snapshot is a JSON document (gzip, then encrypted at rest with APP_SECRET_KEY) holding:
  objects   OUs, users, groups (+ members), computers, contacts: every attribute that can be
            written back (from the schema: not system-only, not constructed, not a back-link),
            plus explicit ACEs. Secrets readable over LDAP (LAPS, BitLocker) are left out.
  gpos      Group Policy containers, their SYSVOL files (base64), WMI filters.
  dns       AD-integrated zones and their records (raw dnsRecord blobs + decoded text).
  policies  Domain password/lockout policy, gPLink on the domain root, fine-grained policies.
  sites     Sites, subnets, site links.

Passwords can't be read over LDAP, so recreated users get a new generated password that must
be changed at first sign-in. Objects are matched by objectGUID within the same domain, or by
their DN relative to the domain root when restoring into another domain.
"""
import base64
import datetime as dt
import gzip
import hashlib
import json
import os
import re
import secrets
import time
import zlib

from ldap3 import MODIFY_DELETE, MODIFY_REPLACE
from ldap3.protocol.microsoft import security_descriptor_control

from . import adutil, config, crypto, dnsrecord, sd as sdmod
from .ldapconn import CTRL_SHOW_DELETED, AD, LdapError

FORMAT = "adac-snapshot/1"
SNAP_DIR = os.path.join(config.DATA_DIR, "snapshots")
CATEGORIES = ["ous", "users", "groups", "computers", "contacts", "gpos", "dns", "policies", "sites"]
OBJECT_KINDS = ["ous", "users", "groups", "computers", "contacts"]
KIND_FILTER = {
    "ous": "(objectClass=organizationalUnit)",
    "users": "(&(objectCategory=person)(objectClass=user))",
    "groups": "(objectClass=group)",
    "computers": "(objectClass=computer)",
    "contacts": "(objectClass=contact)",
}
# Secrets an admin can read over LDAP: never put them in a snapshot file.
SECRET_ATTRS = {"ms-mcs-admpwd", "ms-mcs-admpwdexpirationtime", "mslaps-password", "mslaps-encryptedpassword",
                "mslaps-encryptedpasswordhistory", "mslaps-encrypteddsrmpassword", "mslaps-encrypteddsrmpasswordhistory",
                "msfve-recoverypassword", "msfve-keypackage", "unicodepwd", "dbcspwd", "ntpwdhistory", "lmpwdhistory",
                "supplementalcredentials", "msds-keycredentiallink", "msds-managedpassword", "userpassword"}
# Handled separately or meaningless to write back.
SKIP_ATTRS = {"objectguid", "objectsid", "ntsecuritydescriptor", "member", "memberof", "distinguishedname", "name", "cn",
              "ou", "objectclass", "objectcategory", "instancetype", "whencreated", "whenchanged", "usncreated", "usnchanged",
              "dscorepropagationdata", "replpropertymetadata", "samaccounttype", "pwdlastset", "lastlogon", "lastlogontimestamp",
              "lastlogoff", "logoncount", "badpwdcount", "badpasswordtime", "lockouttime", "iscriticalsystemobject",
              "systemflags", "msds-keyversionnumber", "sidhistory", "admincount", "msds-revealedusers", "isdeleted",
              "lastknownparent", "msds-lastknownrdn", "useraccountcontrol_computed", "gplink", "gpoptions",
              "operatorcount"}  # Samba adds operatorCount=0 to reanimated objects; it means nothing
OU_GP_ATTRS = ["gPLink", "gPOptions"]
GPC_ATTRS = ["displayName", "flags", "versionNumber", "gPCFunctionalityVersion", "gPCFileSysPath",
             "gPCMachineExtensionNames", "gPCUserExtensionNames", "gPCWQLFilter"]
POLICY_ATTRS = ["minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge", "pwdProperties", "lockoutThreshold",
                "lockoutDuration", "lockOutObservationWindow", "ms-DS-MachineAccountQuota", "gPLink", "gPOptions"]
WMI_ATTRS = ["msWMI-Name", "msWMI-Parm1", "msWMI-Parm2", "msWMI-Author", "msWMI-ID", "msWMI-ChangeDate", "msWMI-CreationDate"]
SITE_ATTRS = {"site": ["description", "location", "options"], "subnet": ["description", "location", "siteObject"],
              "siteLink": ["description", "cost", "replInterval", "siteList", "options", "schedule"]}

_writable_cache = {}


def now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ schema
def writable_attrs(ad: AD) -> set:
    key = ad.dc.get("id") or ad.dc.get("host")
    c = _writable_cache.get(key)
    if c and time.time() - c[0] < 3600:
        return c[1]
    out = set()
    for e in ad.search(ad.info["schema_nc"], "(objectClass=attributeSchema)",
                       attrs=["lDAPDisplayName", "systemOnly", "systemFlags", "linkID"], scope="one", limit=20000):
        name = adutil.first(e, "lDAPDisplayName")
        if not name:
            continue
        flags = int(adutil.first(e, "systemFlags", 0) or 0)
        link = adutil.first(e, "linkID")
        if adutil.first(e, "systemOnly") == "TRUE" or flags & 0x4 or (link and int(link) % 2 == 1):
            continue  # system-only, constructed, or a back-link: AD computes these
        if name.lower() in SKIP_ATTRS or name.lower() in SECRET_ATTRS:
            continue
        out.add(name.lower())
    _writable_cache[key] = (time.time(), out)
    return out


def _kind(classes: list) -> str:
    c = [x.lower() for x in classes]
    if "organizationalunit" in c:
        return "ous"
    if "computer" in c:
        return "computers"
    if "group" in c:
        return "groups"
    if "contact" in c:
        return "contacts"
    return "users"


class _SidNames:
    def __init__(self, ad):
        self.ad, self.cache = ad, dict(sdmod.WELL_KNOWN_SIDS)

    def __call__(self, sid):
        if sid in self.cache:
            return self.cache[sid]
        name = ""
        try:
            e = self.ad.find_by_sid(sid)
            if e:
                name = f"{self.ad.info.get('netbios', '')}\\{adutil.first(e, 'sAMAccountName') or adutil.first(e, 'name')}"
        except Exception:  # noqa: BLE001
            pass
        self.cache[sid] = name
        return name


def _explicit_sd(raw, names) -> dict | None:
    if not raw:
        return None
    try:
        b = base64.b64decode(raw["$binary"]) if isinstance(raw, dict) else raw
        s = sdmod.parse(b)
    except Exception:  # noqa: BLE001
        return None
    aces = [a for a in (s.get("dacl") or {}).get("aces", []) if not a.get("flags", 0) & 0x10]
    for a in aces:
        a["trustee"] = names(a["sid"]) if a.get("sid") else ""
    return {"owner": s.get("owner"), "control": s.get("control"), "aces": aces}


# ------------------------------------------------------------------ capture
def capture(ad: AD, categories=None, base: str | None = None, sysvol_content=True, note: str = "", actor: str = "") -> dict:
    cats = [c for c in (categories or CATEGORIES) if c in CATEGORIES]
    base = base or ad.base
    names = _SidNames(ad)
    snap = {"format": FORMAT, "created": now_iso(), "created_by": actor, "note": note, "domain": ad.info["domain"],
            "netbios": ad.info.get("netbios"), "domain_sid": ad.info.get("domain_sid"), "base": ad.base, "scope": base,
            "dc": ad.dc.get("host"), "categories": cats, "objects": {}, "gpos": {}, "wmi": {}, "dns": {},
            "policies": {}, "fgpp": {}, "sites": {}, "warnings": []}
    kinds = [k for k in OBJECT_KINDS if k in cats]
    if kinds:
        writable = writable_attrs(ad)
        filt = "(|" + "".join(KIND_FILTER[k] for k in kinds) + ")"
        rows = ad.search(base, filt, attrs=["*", "objectGUID", "objectSid", "nTSecurityDescriptor"],
                         controls=security_descriptor_control(sdflags=0x05), limit=500000)
        for r in rows:
            a = r["attributes"]
            classes = a.get("objectClass", [])
            kind = _kind(classes)
            if kind not in kinds:
                continue
            if (adutil.first(r, "sAMAccountName") or "").lower() == "krbtgt":
                continue  # the KDC account must never be recreated or edited from a snapshot
            attrs = {k: v for k, v in a.items() if k.lower() in writable}
            if kind == "ous":
                attrs.update({k: v for k, v in a.items() if k in OU_GP_ATTRS})
            guid = adutil.first(r, "objectGUID")
            snap["objects"][guid] = {
                "guid": guid, "sid": adutil.first(r, "objectSid"), "dn": r["dn"], "kind": kind, "classes": classes,
                "attrs": attrs, "members": a.get("member", []) if kind == "groups" else None,
                "critical": adutil.first(r, "isCriticalSystemObject") == "TRUE",
                "sd": _explicit_sd(adutil.first(r, "nTSecurityDescriptor"), names),
            }
    if "gpos" in cats:
        _capture_gpos(ad, snap, names, sysvol_content)
    if "dns" in cats:
        _capture_dns(ad, snap)
    if "policies" in cats:
        e = ad.get(ad.base, POLICY_ATTRS)
        snap["policies"] = {k: v for k, v in (e or {}).get("attributes", {}).items()}
        writable = writable_attrs(ad)
        for r in ad.search("CN=Password Settings Container,CN=System," + ad.base, "(objectClass=msDS-PasswordSettings)",
                           attrs=["*"], scope="one"):
            snap["fgpp"][adutil.rdn_value(r["dn"])] = {"dn": r["dn"], "attrs": {k: v for k, v in r["attributes"].items()
                                                                               if k.lower() in writable or k.lower().startswith("msds-")
                                                                               and k.lower() not in SKIP_ATTRS}}
    if "sites" in cats:
        sites_dn = "CN=Sites," + ad.info["config_nc"]
        for cls, attrs in SITE_ATTRS.items():
            for r in ad.search(sites_dn, f"(objectClass={cls})", attrs=attrs + ["name"]):
                snap["sites"][f"{cls}:{adutil.first(r, 'name')}"] = {"class": cls, "dn": r["dn"], "name": adutil.first(r, "name"),
                                                                     "attrs": {k: v for k, v in r["attributes"].items() if k != "name"}}
    snap["counts"] = counts(snap)
    return snap


def _capture_gpos(ad: AD, snap, names, content: bool):
    from .sysvol import open_sysvol
    from .remote import RemoteError
    gpcs = ad.search("CN=Policies,CN=System," + ad.base, "(objectClass=groupPolicyContainer)",
                     attrs=GPC_ATTRS + ["name", "nTSecurityDescriptor"], scope="one",
                     controls=security_descriptor_control(sdflags=0x05))
    try:
        fs = open_sysvol(ad)
        fs.__enter__()
    except RemoteError as e:
        fs = None
        snap["warnings"].append(f"SYSVOL not readable, GPO files not included: {e.message}")
    try:
        for g in gpcs:
            guid = (adutil.first(g, "name") or adutil.rdn_value(g["dn"])).upper()
            item = {"guid": guid, "dn": g["dn"], "attrs": {k: g["attributes"][k] for k in GPC_ATTRS if k in g["attributes"]},
                    "sd": _explicit_sd(adutil.first(g, "nTSecurityDescriptor"), names), "files": {}}
            if fs:
                try:
                    _walk_files(fs, guid, "", item["files"], content)
                except RemoteError as e:
                    snap["warnings"].append(f"{item['attrs'].get('displayName', [guid])[0]}: SYSVOL folder not readable ({e.message})")
            snap["gpos"][guid] = item
    finally:
        if fs:
            fs.__exit__(None, None, None)
    for r in ad.search("CN=SOM,CN=WMIPolicy,CN=System," + ad.base, "(objectClass=msWMI-Som)", attrs=WMI_ATTRS, scope="one"):
        snap["wmi"][adutil.rdn_value(r["dn"])] = {"dn": r["dn"], "attrs": r["attributes"]}


def _walk_files(fs, guid, rel, out, content, depth=0):
    if depth > 10:
        return
    for e in fs.list_dir(f"{guid}/{rel}" if rel else guid):
        p = f"{rel}/{e['name']}" if rel else e["name"]
        if e["dir"]:
            out[p] = {"dir": True}
            _walk_files(fs, guid, p, out, content, depth + 1)
        else:
            data = fs.read(f"{guid}/{p}")
            item = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            if content:
                item["b64"] = base64.b64encode(data).decode()
            out[p] = item


def _capture_dns(ad: AD, snap):
    from .routers.domain import _zone_bases
    for part, zbase in _zone_bases(ad):
        try:
            zones = ad.search(zbase, "(objectClass=dnsZone)", attrs=["name", "dNSProperty"], limit=5000)
        except LdapError:
            continue
        for z in zones:
            zname = adutil.first(z, "name")
            if zname in ("RootDNSServers", "..TrustAnchors"):
                continue
            nodes = {}
            for n in ad.search(z["dn"], "(objectClass=dnsNode)", attrs=["name", "dnsRecord", "dNSTombstoned"], scope="one",
                               limit=200000):
                if adutil.first(n, "dNSTombstoned") == "TRUE":
                    continue
                recs = []
                for v in n["attributes"].get("dnsRecord", []):
                    if isinstance(v, dict) and "$binary" in v:
                        d = dnsrecord.decode(base64.b64decode(v["$binary"]))
                        if d["type"] == "ZERO":
                            continue
                        recs.append({"b64": v["$binary"], "type": d["type"], "value": d["value"], "ttl": d.get("ttl")})
                nodes[adutil.first(n, "name")] = recs
            snap["dns"][f"{part}:{zname}"] = {"zone": zname, "partition": part, "dn": z["dn"],
                                              "properties": z["attributes"].get("dNSProperty", []), "nodes": nodes}


def counts(snap) -> dict:
    c = {k: 0 for k in OBJECT_KINDS}
    for o in snap["objects"].values():
        c[o["kind"]] = c.get(o["kind"], 0) + 1
    c["gpos"] = len(snap["gpos"])
    c["dns_zones"] = len(snap["dns"])
    c["dns_records"] = sum(len(r) for z in snap["dns"].values() for r in z["nodes"].values())
    c["fgpp"] = len(snap["fgpp"])
    c["sites"] = len(snap["sites"])
    c["gpo_files"] = sum(sum(1 for f in g["files"].values() if not f.get("dir")) for g in snap["gpos"].values())
    return c


# ------------------------------------------------------------------ storage
def _paths(sid: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{6,80}", sid or ""):
        raise ValueError("bad snapshot id")
    return os.path.join(SNAP_DIR, sid + ".snap"), os.path.join(SNAP_DIR, sid + ".meta.json")


def save(snap: dict) -> dict:
    os.makedirs(SNAP_DIR, exist_ok=True)
    sid = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    raw = gzip.compress(json.dumps(snap, separators=(",", ":")).encode(), 6)
    blob = crypto._rest().encrypt(raw)
    path, meta_path = _paths(sid)
    with open(path, "wb") as f:
        f.write(blob)
    os.chmod(path, 0o600)
    meta = {"id": sid, "created": snap["created"], "created_by": snap.get("created_by"), "note": snap.get("note", ""),
            "domain": snap["domain"], "dc": snap.get("dc"), "scope": snap.get("scope"), "categories": snap["categories"],
            "counts": snap["counts"], "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "warnings": snap.get("warnings", []), "imported": snap.get("imported", False)}
    with open(meta_path, "w") as f:
        json.dump(meta, f)
    return meta


def list_meta() -> list:
    if not os.path.isdir(SNAP_DIR):
        return []
    out = []
    for n in os.listdir(SNAP_DIR):
        if n.endswith(".meta.json"):
            try:
                with open(os.path.join(SNAP_DIR, n)) as f:
                    out.append(json.load(f))
            except (OSError, ValueError):
                continue
    return sorted(out, key=lambda m: m["created"], reverse=True)


def load(sid: str) -> dict:
    path, _ = _paths(sid)
    with open(path, "rb") as f:
        return json.loads(gzip.decompress(crypto._rest().decrypt(f.read())))


def export_bytes(sid: str) -> bytes:
    path, _ = _paths(sid)
    with open(path, "rb") as f:
        return crypto._rest().decrypt(f.read())  # plain .json.gz


MAX_IMPORT = 1 << 30  # 1 GiB unpacked: far above a real domain's snapshot, and stops a small "zip bomb" file


def _gunzip(data: bytes) -> bytes:
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = d.decompress(data, MAX_IMPORT + 1)
    if len(out) > MAX_IMPORT or d.unconsumed_tail:
        raise ValueError("it unpacks to more than 1 GiB")
    return out


def import_bytes(data: bytes) -> dict:
    try:
        snap = json.loads(_gunzip(data) if data[:2] == b"\x1f\x8b" else data)
        if not isinstance(snap, dict):
            raise ValueError("not a JSON object")
    except (OSError, ValueError, zlib.error) as e:
        raise ValueError(f"Not a snapshot file: {e}")
    if snap.get("format") != FORMAT:
        raise ValueError("Not a Directory Admin Center snapshot (unknown format)")
    snap["imported"] = True
    snap["counts"] = counts(snap)
    return save(snap)


def delete(sid: str):
    for p in _paths(sid):
        if os.path.exists(p):
            os.remove(p)


def prune(keep: int):
    """Keep the newest `keep` automatic (scheduled) snapshots."""
    auto = [m for m in list_meta() if (m.get("note") or "").startswith("Scheduled")]
    for m in auto[keep:]:
        delete(m["id"])


# ------------------------------------------------------------------ compare
def _norm(vals) -> str:
    vals = vals if isinstance(vals, list) else [vals]
    return json.dumps(sorted(json.dumps(v, sort_keys=True) for v in vals))


def _rel(dn: str, base: str) -> str:
    return dn[: -len(base)].rstrip(",").lower() if dn.lower().endswith(base.lower()) else dn.lower()


def _translate(dn: str, old_base: str, new_base: str) -> str:
    if old_base.lower() == new_base.lower() or not dn.lower().endswith(old_base.lower()):
        return dn
    return dn[: -len(old_base)] + new_base


def _dns_key(r) -> str:
    """Record identity for comparison. The SOA serial goes up by itself on every DNS change, so
    compare SOA records without it (restoring an old serial would also break zone transfers)."""
    if r["type"] == "SOA":
        parts = str(r["value"]).split()
        if len(parts) >= 3:
            parts[2] = "*"
        return "SOA " + " ".join(parts)
    return f"{r['type']} {r['value']}"


def diff(old: dict, new: dict) -> dict:
    """What changed from `old` (a snapshot) to `new` (live state or a later snapshot)."""
    same_domain = bool(old.get("domain_sid")) and old.get("domain_sid") == new.get("domain_sid")
    ob, nb = old["base"], new["base"]
    key = (lambda o, base: o["guid"]) if same_domain else (lambda o, base: f"{o['kind']}|{_rel(o['dn'], base)}")
    old_objs = {key(o, ob): o for o in old["objects"].values()}
    new_objs = {key(o, nb): o for o in new["objects"].values()}
    kinds = set(old["categories"]) & set(new["categories"])
    changes = []

    def member_set(o, base, objs_by_dn):
        return {_rel(m, base) for m in (o.get("members") or [])}

    for k, o in old_objs.items():
        if o["kind"] not in kinds:
            continue
        n = new_objs.get(k)
        name = adutil.rdn_value(o["dn"])
        if n is None:
            changes.append({"id": f"obj:{o['guid']}", "category": o["kind"], "change": "deleted", "name": name,
                            "dn": _translate(o["dn"], ob, nb), "critical": o.get("critical"),
                            "detail": "Exists in the snapshot but not any more"})
            continue
        c = {"id": f"obj:{o['guid']}", "category": o["kind"], "change": "modified", "name": name, "dn": n["dn"],
             "old_dn": _translate(o["dn"], ob, nb), "live_guid": n["guid"], "attrs": [], "members": None,
             "critical": o.get("critical"), "acl": False}
        if _rel(o["dn"], ob) != _rel(n["dn"], nb):
            c["moved"] = True
        for a in sorted(set(o["attrs"]) | set(n["attrs"]), key=str.lower):
            ov, nv = o["attrs"].get(a), n["attrs"].get(a)
            if _norm(ov or []) != _norm(nv or []):
                c["attrs"].append({"name": a, "old": ov, "new": nv})
        if o["kind"] == "groups":
            om, nm = member_set(o, ob, None), member_set(n, nb, None)
            if om != nm:
                c["members"] = {"removed": sorted(om - nm), "added": sorted(nm - om)}
        if same_domain and (o.get("sd") or {}).get("aces") is not None and n.get("sd") is not None:
            strip = lambda aces: _norm([{k: v for k, v in a.items() if k != "trustee"} for a in aces])  # noqa: E731
            if strip(o["sd"]["aces"]) != strip(n["sd"]["aces"]):
                c["acl"] = True
                c["acl_detail"] = {"old": len(o["sd"]["aces"]), "new": len(n["sd"]["aces"])}
        if c.get("moved") or c["attrs"] or c["members"] or c["acl"]:
            parts = []
            if c.get("moved"):
                parts.append(f"moved/renamed from {c['old_dn']}")
            if c["attrs"]:
                parts.append(f"{len(c['attrs'])} attribute(s)")
            if c["members"]:
                parts.append(f"members +{len(c['members']['added'])}/-{len(c['members']['removed'])}")
            if c["acl"]:
                parts.append("permissions")
            c["detail"] = ", ".join(parts)
            changes.append(c)
    for k, n in new_objs.items():
        if n["kind"] in kinds and k not in old_objs:
            changes.append({"id": f"new:{n['guid']}", "category": n["kind"], "change": "added", "name": adutil.rdn_value(n["dn"]),
                            "dn": n["dn"], "critical": n.get("critical"), "detail": "Created after the snapshot"})

    # Same place, different object: it was deleted and recreated (new GUID/SID). Show one "replaced" row.
    if same_domain:
        added = {(c["category"], _rel(c["dn"], nb)): c for c in changes if c["change"] == "added" and c["id"].startswith("new:")}
        merged = []
        for c in changes:
            if c["change"] != "deleted" or not c["id"].startswith("obj:"):
                continue
            a = added.get((c["category"], _rel(c["dn"], nb)))
            if not a:
                continue
            o, n = old["objects"][c["id"][4:]], new["objects"][a["id"][4:]]
            r = {"id": c["id"], "category": c["category"], "change": "replaced", "name": c["name"], "dn": n["dn"], "old_dn": n["dn"],
                 "live_guid": n["guid"], "critical": c.get("critical"), "attrs": [], "members": None, "acl": False}
            for at in sorted(set(o["attrs"]) | set(n["attrs"]), key=str.lower):
                if _norm(o["attrs"].get(at) or []) != _norm(n["attrs"].get(at) or []):
                    r["attrs"].append({"name": at, "old": o["attrs"].get(at), "new": n["attrs"].get(at)})
            if o["kind"] == "groups":
                om, nm = member_set(o, ob, None), member_set(n, nb, None)
                if om != nm:
                    r["members"] = {"removed": sorted(om - nm), "added": sorted(nm - om)}
            r["detail"] = ("Deleted and recreated as a new object (new SID)"
                           + (f"; {len(r['attrs'])} attribute(s) differ" if r["attrs"] else "")
                           + (f"; members +{len(r['members']['added'])}/-{len(r['members']['removed'])}" if r["members"] else ""))
            merged.append((c, a, r))
        for c, a, r in merged:
            changes.remove(c)
            changes.remove(a)
            changes.append(r)

    if "gpos" in kinds:
        for g, o in old["gpos"].items():
            n = new["gpos"].get(g)
            name = (o["attrs"].get("displayName") or [g])[0]
            if n is None:
                changes.append({"id": f"gpo:{g}", "category": "gpos", "change": "deleted", "name": name, "detail": "GPO deleted"})
                continue
            # The version (versionNumber / GPT.INI) only says "something changed"; a restore raises it on
            # purpose so clients re-apply. Compare the settings themselves.
            attrs = [{"name": a, "old": o["attrs"].get(a), "new": n["attrs"].get(a)} for a in GPC_ATTRS
                     if a != "versionNumber" and _norm([str(x).lower() for x in o["attrs"].get(a) or []])
                     != _norm([str(x).lower() for x in n["attrs"].get(a) or []])]
            of = {p: f.get("sha256") for p, f in o["files"].items() if not f.get("dir") and p.lower() != "gpt.ini"}
            nf = {p: f.get("sha256") for p, f in n["files"].items() if not f.get("dir") and p.lower() != "gpt.ini"}
            files = {"missing": sorted(set(of) - set(nf)), "extra": sorted(set(nf) - set(of)),
                     "changed": sorted(p for p in of if p in nf and of[p] != nf[p])}
            if attrs or any(files.values()):
                changes.append({"id": f"gpo:{g}", "category": "gpos", "change": "modified", "name": name, "attrs": attrs, "files": files,
                                "detail": ", ".join(x for x in [f"{len(attrs)} setting(s)" if attrs else "",
                                                               f"{sum(len(v) for v in files.values())} file change(s)" if any(files.values()) else ""] if x)})
        for g, n in new["gpos"].items():
            if g not in old["gpos"]:
                changes.append({"id": f"newgpo:{g}", "category": "gpos", "change": "added",
                                "name": (n["attrs"].get("displayName") or [g])[0], "detail": "GPO created after the snapshot"})

    if "dns" in kinds:
        for z, o in old["dns"].items():
            n = new["dns"].get(z)
            if n is None:
                changes.append({"id": f"zone:{z}", "category": "dns", "change": "deleted", "name": o["zone"], "detail": f"Zone deleted ({len(o['nodes'])} names)"})
                continue
            for node, recs in o["nodes"].items():
                nrecs = n["nodes"].get(node)
                ok = {_dns_key(r) for r in recs}
                nk = {_dns_key(r) for r in (nrecs or [])}
                if ok != nk:
                    changes.append({"id": f"dns:{z}|{node}", "category": "dns", "change": "deleted" if nrecs is None else "modified",
                                    "name": f"{node}.{o['zone']}" if node != "@" else o["zone"],
                                    "records": {"missing": sorted(ok - nk), "extra": sorted(nk - ok)},
                                    "detail": f"{len(ok - nk)} missing, {len(nk - ok)} added record(s)"})
            for node in n["nodes"]:
                if node not in o["nodes"]:
                    changes.append({"id": f"newdns:{z}|{node}", "category": "dns", "change": "added",
                                    "name": f"{node}.{o['zone']}", "detail": "Name added after the snapshot"})

    if "policies" in kinds:
        attrs = [{"name": a, "old": old["policies"].get(a), "new": new["policies"].get(a)} for a in POLICY_ATTRS
                 if _norm(old["policies"].get(a) or []) != _norm(new["policies"].get(a) or [])]
        if attrs:
            changes.append({"id": "policy:domain", "category": "policies", "change": "modified", "name": "Domain policy & links",
                            "attrs": attrs, "detail": ", ".join(a["name"] for a in attrs)})
        for k, o in old["fgpp"].items():
            n = new["fgpp"].get(k)
            if n is None:
                changes.append({"id": f"fgpp:{k}", "category": "policies", "change": "deleted", "name": k, "detail": "Fine-grained policy deleted"})
            else:
                attrs = [{"name": a, "old": o["attrs"].get(a), "new": n["attrs"].get(a)} for a in sorted(set(o["attrs"]) | set(n["attrs"]))
                         if _norm(o["attrs"].get(a) or []) != _norm(n["attrs"].get(a) or [])]
                if attrs:
                    changes.append({"id": f"fgpp:{k}", "category": "policies", "change": "modified", "name": k, "attrs": attrs,
                                    "detail": ", ".join(a["name"] for a in attrs)})
    if "sites" in kinds:
        for k, o in old["sites"].items():
            n = new["sites"].get(k)
            if n is None:
                changes.append({"id": f"site:{k}", "category": "sites", "change": "deleted", "name": f"{o['class']} {o['name']}", "detail": "Deleted"})
                continue
            attrs = [{"name": a, "old": o["attrs"].get(a), "new": n["attrs"].get(a)} for a in sorted(set(o["attrs"]) | set(n["attrs"]))
                     if _norm(o["attrs"].get(a) or []) != _norm(n["attrs"].get(a) or [])]
            if attrs:
                changes.append({"id": f"site:{k}", "category": "sites", "change": "modified", "name": f"{o['class']} {o['name']}",
                                "attrs": attrs, "detail": ", ".join(a["name"] for a in attrs)})
    summary = {}
    for c in changes:
        s = summary.setdefault(c["category"], {"added": 0, "deleted": 0, "modified": 0, "replaced": 0})
        s[c["change"]] += 1
    return {"same_domain": same_domain, "summary": summary, "changes": changes, "total": len(changes)}


# ------------------------------------------------------------------ restore
def plan(snap: dict, live: dict, d: dict) -> list:
    """Turn a diff into restore steps. Each step can be selected individually."""
    steps = []
    same = d["same_domain"]
    for c in d["changes"]:
        cid, cat, ch = c["id"], c["category"], c["change"]
        w = []
        if c.get("critical"):
            w.append("Built-in system object: only attributes and memberships are restored.")
        if cat in OBJECT_KINDS:
            if ch == "deleted":
                if c.get("critical"):
                    continue
                action = "recreate"
                label = f"Restore deleted {cat[:-1]} {c['name']}"
                w.append("Brought back from Deleted Objects when possible (keeps its SID); otherwise recreated with a new SID, "
                         "so permissions elsewhere that referred to the old object won't apply.")
                if cat == "users":
                    w.append("If recreated, it gets a new password that must be changed at first sign-in.")
                if cat == "computers":
                    w.append("If recreated, the computer must be rejoined to the domain.")
                steps.append({"id": cid, "category": cat, "action": action, "label": label, "dn": c["dn"],
                              "warnings": w, "default": True, "order": 10 if cat == "ous" else 20})
            elif ch in ("modified", "replaced"):
                if ch == "replaced":
                    w = w + ["This object was deleted and recreated after the snapshot: its attributes and memberships are "
                             "restored, but it keeps its new SID."]
                if c.get("moved") and not c.get("critical"):
                    steps.append({"id": cid + ":move", "category": cat, "action": "move", "label": f"Move {c['name']} back",
                                  "dn": c["dn"], "detail": f"{c['dn']} → {c['old_dn']}", "warnings": w, "default": True, "order": 30})
                if c["attrs"]:
                    steps.append({"id": cid + ":attrs", "category": cat, "action": "attrs", "label": f"Revert {len(c['attrs'])} attribute(s) on {c['name']}",
                                  "dn": c["old_dn"], "detail": ", ".join(a["name"] for a in c["attrs"]), "warnings": w,
                                  "default": True, "order": 40})
                if c["members"]:
                    steps.append({"id": cid + ":members", "category": cat, "action": "members", "label": f"Restore members of {c['name']}",
                                  "dn": c["old_dn"], "detail": f"re-add {len(c['members']['removed'])}, remove {len(c['members']['added'])}",
                                  "warnings": w, "default": True, "order": 50})
                if c.get("acl") and same:
                    steps.append({"id": cid + ":acl", "category": cat, "action": "acl", "label": f"Restore permissions on {c['name']}",
                                  "dn": c["old_dn"], "detail": "explicit access control entries", "warnings": w, "default": True, "order": 60})
            elif ch == "added" and not c.get("critical"):
                steps.append({"id": cid, "category": cat, "action": "delete", "label": f"Delete {c['name']} (created after the snapshot)",
                              "dn": c["dn"], "warnings": ["It will go to the Recycle Bin / Deleted Objects."], "default": False, "order": 90})
        elif cat == "gpos":
            if ch in ("deleted", "modified"):
                steps.append({"id": cid, "category": cat, "action": "gpo", "label": f"{'Recreate' if ch == 'deleted' else 'Revert'} GPO {c['name']}",
                              "detail": c.get("detail"), "warnings": ["GPO version is increased so clients re-apply it."],
                              "default": True, "order": 70})
            elif ch == "added":
                steps.append({"id": cid, "category": cat, "action": "delete_gpo", "label": f"Delete GPO {c['name']} (created after the snapshot)",
                              "warnings": [], "default": False, "order": 90})
        elif cat == "dns":
            if ch in ("deleted", "modified"):
                steps.append({"id": cid, "category": cat, "action": "dns", "label": f"Restore DNS {c['name']}", "detail": c.get("detail"),
                              "warnings": ["Records added since the snapshot on this name are removed."] if c.get("records", {}).get("extra") else [],
                              "default": True, "order": 80})
            elif ch == "added":
                steps.append({"id": cid, "category": cat, "action": "delete_dns", "label": f"Delete DNS name {c['name']} (added after the snapshot)",
                              "warnings": [], "default": False, "order": 90})
        elif cat in ("policies", "sites"):
            steps.append({"id": cid, "category": cat, "action": cat[:-1] if cat == "sites" else "policy",
                          "label": f"{'Restore' if ch == 'deleted' else 'Revert'} {c['name']}", "detail": c.get("detail"), "warnings": [],
                          "default": True, "order": 85})
    steps.sort(key=lambda s: (s["order"], s.get("dn", "").count(",") if s["action"] != "delete" else -s.get("dn", "").count(",")))
    return steps


class Restorer:
    def __init__(self, ad: AD, snap: dict, live: dict, d: dict):
        self.ad, self.snap, self.live, self.d = ad, snap, live, d
        self.ob, self.nb = snap["base"], ad.base
        self.changes = {c["id"]: c for c in d["changes"]}
        self.passwords = []

    def tr(self, dn):
        return _translate(dn, self.ob, self.nb)

    def obj(self, cid):
        return self.snap["objects"].get(cid.split(":", 1)[1].split(":")[0])

    def run(self, steps: list) -> list:
        results = []
        for s in steps:
            r = {"id": s["id"], "label": s["label"], "ok": False, "detail": "", "warnings": []}
            try:
                fn = getattr(self, "do_" + s["action"])
                r["detail"] = fn(s) or "Done"
                r["ok"] = True
            except LdapError as e:
                r["detail"] = e.message
            except Exception as e:  # noqa: BLE001 - report and continue with the next step
                r["detail"] = str(e)
            results.append(r)
        # Samba doesn't replicate SYSVOL: copy restored GPO files to the other DCs right away
        gpos = [s["id"].split(":", 1)[1] for s, r in zip(steps, results) if r["ok"] and s["action"] == "gpo"]
        gone = [s["id"].split(":", 1)[1] for s, r in zip(steps, results) if r["ok"] and s["action"] == "delete_gpo"]
        if gpos or gone:
            results.append(self._push_sysvol(gpos, gone))
        return results

    def _push_sysvol(self, gpos, gone):
        from .routers.sysvolsync import push_everywhere
        p = push_everywhere(self.ad, gpos, gone)
        r = {"id": "sysvol-push", "label": "Copy the restored Group Policy files to the other domain controllers",
             "ok": p["ok"], "detail": "", "warnings": []}
        if p.get("error"):
            r["detail"] = p["error"] + ". Use Group Policy > SYSVOL consistency to copy them."
        elif not p["targets"]:
            r["detail"] = "No other Samba DCs to copy to"
        else:
            bad = [x for x in p["results"] if not x["ok"]]
            hosts = ", ".join(sorted({x["host"].split(".")[0] for x in p["results"]}))
            r["detail"] = (f"Copied to {hosts}" if not bad else
                           "Failed on " + "; ".join(f"{x['host']}: {x['error']}" for x in bad[:3])
                           + ". Use Group Policy > SYSVOL consistency to retry.")
            r["warnings"] = [x["warning"] for x in p["results"] if x.get("warning")]
        if p["skipped"]:
            r["warnings"].append("Windows DCs get the files through DFS-R replication: " + ", ".join(p["skipped"]))
        return r

    # --- objects
    def _writable_values(self, o):
        out = {}
        for a, vals in o["attrs"].items():
            if a.lower() in ("useraccountcontrol", "primarygroupid", "grouptype") or a in OU_GP_ATTRS:
                continue
            out[a] = vals if isinstance(vals, list) else [vals]
        return out

    def do_recreate(self, s):
        o = self.obj(s["id"])
        dn = self.tr(o["dn"])
        # 1. reanimate from Deleted Objects (keeps objectGUID/SID; Recycle Bin keeps attributes too)
        if self.d["same_domain"]:
            hits = self.ad.search("CN=Deleted Objects," + self.ad.base,
                                  f"(objectGUID={adutil.guid_ldap_escape(o['guid'])})", attrs=["1.1"],
                                  controls=[CTRL_SHOW_DELETED], scope="one")
            if hits:
                ok = self.ad.conn.modify(hits[0]["dn"], {"isDeleted": [(MODIFY_DELETE, [])],
                                                         "distinguishedName": [(MODIFY_REPLACE, [dn])]},
                                         controls=[CTRL_SHOW_DELETED])
                if ok:
                    self._apply_attrs(dn, o, everything=True)
                    if o["kind"] == "users":
                        pw = crypto.generate_password()
                        try:
                            self.ad.set_password(dn, pw)
                            self.ad.modify(dn, {"pwdLastSet": ("replace", ["0"])})
                            self.passwords.append({"dn": dn, "password": pw})
                        except LdapError:
                            pass
                    return "Brought back from Deleted Objects (same SID)"
        # 2. recreate
        rdn_attr = dn.split("=", 1)[0]
        classes = [c for c in o["classes"] if c.lower() != "top"][-1:]
        attrs = self._writable_values(o)
        kind = o["kind"]
        if kind == "users":
            attrs["userAccountControl"] = ["514"]
        elif kind == "computers":
            attrs["userAccountControl"] = ["4096"]
        elif kind == "groups":
            attrs["groupType"] = o["attrs"].get("groupType", ["-2147483646"])
        try:
            self.ad.add(dn, classes, attrs)
        except LdapError:
            minimal = {k: v for k, v in attrs.items() if k.lower() in ("samaccountname", "useraccountcontrol", "grouptype",
                                                                         "userprincipalname", "givenname", "sn", "displayname")}
            self.ad.add(dn, classes, minimal)
            self._apply_attrs(dn, o, everything=True)
        if kind == "users":
            pw = crypto.generate_password()
            self.ad.set_password(dn, pw)
            self.ad.modify(dn, {"pwdLastSet": ("replace", ["0"])})
            self.passwords.append({"dn": dn, "password": pw})
        if "userAccountControl" in o["attrs"] and kind in ("users", "computers"):
            self.ad.modify(dn, {"userAccountControl": ("replace", o["attrs"]["userAccountControl"])})
        if kind == "ous":
            gp = {a: ("replace", o["attrs"][a]) for a in OU_GP_ATTRS if a in o["attrs"]}
            if gp:
                self.ad.modify(dn, gp)
        if kind == "groups" and o.get("members"):
            self._set_members(dn, o)
        return f"Recreated ({rdn_attr})"

    def _apply_attrs(self, dn, o, everything=False, names=None):
        current = self.ad.get(dn, ["*"]) or {"attributes": {}}
        cur = current["attributes"]
        failed = []
        for a, vals in o["attrs"].items():
            if names is not None and a not in names:
                continue
            if a.lower() in ("primarygroupid",):
                continue
            want = vals if isinstance(vals, list) else [vals]
            if _norm(cur.get(a) or []) == _norm(want):
                continue
            try:
                self.ad.modify(dn, {a: ("replace", want)})
            except LdapError as e:
                failed.append(f"{a}: {e.message}")
        if names is not None:
            for a in names:  # attributes that didn't exist in the snapshot: clear them
                if a not in o["attrs"] and a in cur:
                    try:
                        self.ad.modify(dn, {a: ("replace", [])})
                    except LdapError as e:
                        failed.append(f"{a}: {e.message}")
        if failed:
            raise LdapError("Some attributes could not be restored: " + "; ".join(failed[:5]))

    def do_attrs(self, s):
        c = self.changes[s["id"].rsplit(":", 1)[0]]
        o = self.obj(c["id"])
        self._apply_attrs(c["dn"], o, names=[a["name"] for a in c["attrs"]])
        return f"{len(c['attrs'])} attribute(s) restored"

    def do_move(self, s):
        c = self.changes[s["id"].rsplit(":", 1)[0]]
        target = c["old_dn"]
        rdn, parent = adutil.split_dn(target)[0], adutil.parent_dn(target)
        self.ad.rename(c["dn"], rdn, parent if adutil.parent_dn(c["dn"]).lower() != parent.lower() else None)
        c["dn"] = target
        return f"Moved to {target}"

    def _set_members(self, dn, o):
        want = {self.tr(m).lower(): self.tr(m) for m in (o.get("members") or [])}
        cur = {m.lower(): m for m in ((self.ad.get(dn, ["member"]) or {"attributes": {}})["attributes"].get("member", []))}
        add = [want[k] for k in want if k not in cur]
        rem = [cur[k] for k in cur if k not in want]
        errors = []
        for m in add:
            try:
                self.ad.modify(dn, {"member": ("add", [m])})
            except LdapError as e:
                errors.append(f"{adutil.rdn_value(m)}: {e.message}")
        for m in rem:
            try:
                self.ad.modify(dn, {"member": ("delete", [m])})
            except LdapError as e:
                errors.append(f"{adutil.rdn_value(m)}: {e.message}")
        if errors:
            raise LdapError(f"Members re-added {len(add) - len(errors)}; problems: " + "; ".join(errors[:5]))
        return f"{len(add)} re-added, {len(rem)} removed"

    def do_members(self, s):
        c = self.changes[s["id"].rsplit(":", 1)[0]]
        return self._set_members(c["dn"], self.obj(c["id"]))

    def do_acl(self, s):
        c = self.changes[s["id"].rsplit(":", 1)[0]]
        o = self.obj(c["id"])
        cur = sdmod.parse(self.ad.get_sd(c["dn"], 0x04))
        inherited = [a for a in cur["dacl"]["aces"] if a.get("flags", 0) & 0x10]
        explicit = [{k: v for k, v in a.items() if k != "trustee"} for a in o["sd"]["aces"]]
        cur["dacl"]["aces"] = sdmod.canonicalize(explicit + inherited)
        self.ad.set_sd(c["dn"], sdmod.serialize({"revision": 1, "control": cur["control"], "owner": None, "group": None,
                                                 "sacl": None, "dacl": cur["dacl"]}), 0x04)
        return f"{len(explicit)} explicit permission(s) restored"

    def do_delete(self, s):
        self.ad.delete(s["dn"], recursive=s["category"] == "ous")
        return "Deleted"

    # --- GPOs
    def do_gpo(self, s):
        from .routers import gpo as gpomod
        from .sysvol import open_sysvol
        g = s["id"].split(":", 1)[1]
        o = self.snap["gpos"][g]
        dn = f"CN={g},CN=Policies,CN=System,{self.nb}"
        live = self.ad.get(dn, ["versionNumber"])
        live_ver = int(adutil.first(live, "versionNumber", 0) or 0) if live else 0
        snap_ver = int((o["attrs"].get("versionNumber") or ["0"])[0])
        # higher than both, in both halves, so every client re-applies the restored settings
        new_ver = ((max(live_ver >> 16, snap_ver >> 16) + 1) << 16) | (max(live_ver & 0xFFFF, snap_ver & 0xFFFF) + 1)
        attrs = {k: v for k, v in o["attrs"].items() if k not in ("versionNumber", "gPCFileSysPath")}
        dom = self.ad.info["domain"].lower()
        old_path = (o["attrs"].get("gPCFileSysPath") or [""])[0]
        attrs["gPCFileSysPath"] = [old_path if self.d["same_domain"] and old_path
                                   else f"\\\\{dom}\\SysVol\\{dom}\\Policies\\{g}"]
        if not live:
            self.ad.add(dn, ["groupPolicyContainer"], {**attrs, "versionNumber": [str(new_ver)]})
            for sub in ("User", "Machine"):
                try:
                    self.ad.add(f"CN={sub},{dn}", ["container"], {})
                except LdapError:
                    pass
        else:
            self.ad.modify(dn, {**{k: ("replace", v) for k, v in attrs.items()}, "versionNumber": ("replace", [str(new_ver)])})
        files = {p: f for p, f in o["files"].items()}
        if not files:
            return "GPO object restored (the snapshot had no SYSVOL files for it)"
        with open_sysvol(self.ad) as fs:
            plan_ = gpomod._new_items_plan(self.ad, fs) if not fs.exists(g) else "ok"
            existing = {}
            if fs.exists(g):
                tmp = {}
                _walk_files(fs, g, "", tmp, False)
                existing = tmp
            # mirror: remove files that weren't in the snapshot
            for p in sorted((p for p in existing if p not in files and not existing[p].get("dir")), reverse=True):
                import smbclient
                try:
                    smbclient.remove(fs._p(f"{g}/{p}"), **fs._kw())
                except Exception:  # noqa: BLE001
                    pass
            for p in sorted(p for p, f in files.items() if f.get("dir")):
                if p not in existing:
                    fs.mkdir(f"{g}/{p}")
            fs.mkdir(g)
            for p, f in files.items():
                if f.get("dir"):
                    continue
                data = base64.b64decode(f.get("b64", ""))
                if p.lower() == "gpt.ini":
                    text, enc = gpomod._decode_text(data)
                    data = gpomod._encode_text(gpomod.gpfiles.write_gpt_version(text or "[General]\r\n", new_ver), enc or "utf-8")
                fs.write(f"{g}/{p}", data, mkdirs=True)
            if plan_ == "reset" or (fs.kind == "smb" and self.ad.dc.get("type") != "windows" and gpomod._port_open(
                    (self.ad.dc.get("ssh") or {}).get("host") or self.ad.dc["host"], int((self.ad.dc.get("ssh") or {}).get("port") or 22))
                    and (self.ad.dc.get("ssh") or {}).get("enabled")):
                gpomod._sysvolreset(self.ad)
        return f"Restored ({sum(1 for f in files.values() if not f.get('dir'))} file(s)), version raised so clients re-apply it"

    def do_delete_gpo(self, s):
        from .routers import gpo as gpomod
        g = s["id"].split(":", 1)[1]
        gpomod.delete_gpo(g, self.ad)
        return "Deleted"

    # --- DNS
    def do_dns(self, s):
        zkey, node = s["id"].split(":", 1)[1].split("|", 1)
        z = self.snap["dns"][zkey]
        zone_dn = _translate(z["dn"], self.ob, self.nb)
        recs = z["nodes"].get(node) or []
        node_dn = f"DC={adutil.escape_rdn(node)},{zone_dn}"
        # never roll the SOA back: keep the live SOA (its serial only moves forward)
        live_recs = ((self.live.get("dns") or {}).get(zkey) or {}).get("nodes", {}).get(node) or []
        live_soa = [r for r in live_recs if r["type"] == "SOA"]
        vals = [{"$binary": r["b64"]} for r in recs if not (r["type"] == "SOA" and live_soa)]
        vals += [{"$binary": r["b64"]} for r in live_soa]
        if self.ad.get(node_dn, ["1.1"]):
            self.ad.modify(node_dn, {"dnsRecord": ("replace", vals), "dNSTombstoned": ("replace", ["FALSE"])})
        else:
            self.ad.add(node_dn, ["dnsNode"], {"dnsRecord": vals})
        return f"{len(recs)} record(s) restored"

    def do_delete_dns(self, s):
        zkey, node = s["id"].split(":", 1)[1].split("|", 1)
        z = self.live["dns"][zkey]
        self.ad.delete(f"DC={adutil.escape_rdn(node)},{z['dn']}")
        return "Deleted"

    # --- policies & sites
    def do_policy(self, s):
        if s["id"] == "policy:domain":
            changes = {a: ("replace", self.snap["policies"].get(a) or []) for a in POLICY_ATTRS
                       if _norm(self.snap["policies"].get(a) or []) != _norm(self.live["policies"].get(a) or [])}
            if changes:
                self.ad.modify(self.nb, changes)
            return f"{len(changes)} setting(s) restored"
        k = s["id"].split(":", 1)[1]
        o = self.snap["fgpp"][k]
        dn = _translate(o["dn"], self.ob, self.nb)
        attrs = {a: (v if isinstance(v, list) else [v]) for a, v in o["attrs"].items() if a.lower() != "objectclass"}
        if self.ad.get(dn, ["1.1"]):
            self.ad.modify(dn, {a: ("replace", v) for a, v in attrs.items()})
        else:
            self.ad.add(dn, ["msDS-PasswordSettings"], attrs)
        return "Restored"

    def do_site(self, s):
        k = s["id"].split(":", 1)[1]
        o = self.snap["sites"][k]
        cfg_old = "CN=Configuration," + self.ob
        cfg_new = self.ad.info["config_nc"]
        dn = _translate(o["dn"], cfg_old, cfg_new)
        attrs = {a: [(_translate(x, cfg_old, cfg_new) if isinstance(x, str) else x) for x in (v if isinstance(v, list) else [v])]
                 for a, v in o["attrs"].items()}
        if self.ad.get(dn, ["1.1"]):
            self.ad.modify(dn, {a: ("replace", v) for a, v in attrs.items()})
        else:
            self.ad.add(dn, [o["class"]], attrs)
        return "Restored"
