"""Generic directory access (ADSI-Edit style): browse, read/write any attribute,
create/delete/move/rename any object, security descriptors, schema."""
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import adutil, sd as sdmod
from ..ldapconn import AD, LdapError
from ..sessions import ad_dep, audit

router = APIRouter(prefix="/api/dir", tags=["directory"])

CONTAINER_CLASSES = {"organizationalUnit", "container", "builtinDomain", "domainDNS", "lostAndFound",
                     "msDS-QuotaContainer", "configuration", "dMD", "sitesContainer", "site",
                     "serversContainer", "server", "subnetContainer", "interSiteTransportContainer",
                     "interSiteTransport", "msDS-PasswordSettingsContainer", "rpcContainer",
                     "infrastructureUpdate", "crossRefContainer", "dnsZone", "groupPolicyContainer",
                     "msTPM-InformationObjectsContainer", "msImaging-PSPs", "msDS-AuthNPolicies",
                     "msDS-AuthNPolicySilos", "msDS-ClaimTypes", "msDS-ResourceProperties",
                     "fileLinkTracking", "nTDSService", "physicalLocation", "classStore"}

EXTRA_OPERATIONAL = ["canonicalName", "msDS-UserPasswordExpiryTimeComputed", "msDS-User-Account-Control-Computed",
                     "allowedChildClassesEffective", "createTimeStamp", "modifyTimeStamp", "structuralObjectClass",
                     "msDS-PrincipalName", "tokenGroups", "msDS-ResultantPSO"]


def object_kind(classes):
    c = [x.lower() for x in classes or []]
    if "computer" in c:
        return "computer"
    if "user" in c or "inetorgperson" in c:
        return "user"
    if "group" in c:
        return "group"
    if "contact" in c:
        return "contact"
    if "organizationalunit" in c:
        return "ou"
    if "grouppolicycontainer" in c:
        return "gpo"
    if "domaindns" in c:
        return "domain"
    if "builtindomain" in c or "container" in c or "lostandfound" in c:
        return "container"
    return "other"


def summarize(e):
    classes = e["attributes"].get("objectClass", [])
    return {
        "dn": e["dn"],
        "name": adutil.first(e, "name") or adutil.rdn_value(e["dn"]),
        "objectClass": classes[-1] if classes else "",
        "classes": classes,
        "kind": object_kind(classes),
        "description": adutil.first(e, "description", ""),
        "container": any(c in CONTAINER_CLASSES for c in classes),
    }


@router.get("/rootdse")
def rootdse(ad: AD = Depends(ad_dep)):
    root = ad.rootdse()
    return {"attributes": root["attributes"], "info": {k: v for k, v in ad.info.items() if not k.startswith("_")}}


@router.get("/children")
def children(dn: str = "", containers_only: bool = False, ad: AD = Depends(ad_dep)):
    if not dn:
        root = ad.rootdse(["namingContexts", "defaultNamingContext"])
        ncs = root["attributes"].get("namingContexts", [])
        return [{"dn": nc, "name": nc, "objectClass": "namingContext", "kind": "domain" if nc == ad.base else "container",
                 "container": True, "classes": []} for nc in ncs]
    filt = "(objectClass=*)"
    if containers_only:
        filt = "(|" + "".join(f"(objectClass={c})" for c in sorted(CONTAINER_CLASSES)) + ")"
    rows = ad.search(dn, filt, attrs=["name", "objectClass", "description"], scope="one", limit=5000)
    out = [summarize(r) for r in rows]
    out.sort(key=lambda x: (not x["container"], x["name"].lower()))
    return out


@router.get("/object")
def get_object(dn: str, attrs: str = "", ad: AD = Depends(ad_dep)):
    wanted = [a for a in attrs.split(",") if a] if attrs else ["*"] + EXTRA_OPERATIONAL
    e = ad.get(dn, wanted)
    if not e:
        raise HTTPException(404, "Object not found")
    e["kind"] = object_kind(e["attributes"].get("objectClass"))
    return e


class Change(BaseModel):
    attr: str
    op: str  # add | delete | replace
    values: list = []


class ModifyIn(BaseModel):
    dn: str
    changes: list[Change]


@router.patch("/object")
def modify_object(body: ModifyIn, ad: AD = Depends(ad_dep)):
    changes = {}
    for c in body.changes:
        if c.op not in ("add", "delete", "replace"):
            raise HTTPException(400, f"bad op {c.op}")
        changes.setdefault(c.attr, []).append((c.op, c.values))
    try:
        ad.modify(body.dn, changes)
    except LdapError as e:
        audit(ad, "object.modify", body.dn, False, {"changes": [c.dict() for c in body.changes], "error": e.message})
        raise
    audit(ad, "object.modify", body.dn, True,
          {"changes": [{"attr": c.attr, "op": c.op, "values": c.values if c.attr.lower() not in ("unicodepwd", "userpassword") else ["***"]}
                       for c in body.changes]})
    return {"ok": True}


class CreateIn(BaseModel):
    parent: str
    rdn: str  # e.g. "CN=Foo" or "OU=Bar"
    objectClass: list[str]
    attributes: dict = {}


@router.post("/object")
def create_object(body: CreateIn, ad: AD = Depends(ad_dep)):
    key, _, val = body.rdn.partition("=")
    dn = f"{key}={adutil.escape_rdn(adutil.unescape_rdn(val))},{body.parent}"
    try:
        ad.add(dn, body.objectClass, body.attributes)
    except LdapError as e:
        audit(ad, "object.create", dn, False, {"error": e.message})
        raise
    audit(ad, "object.create", dn, True, {"objectClass": body.objectClass})
    return {"dn": dn}


@router.delete("/object")
def delete_object(dn: str, recursive: bool = False, ad: AD = Depends(ad_dep)):
    try:
        ad.delete(dn, recursive)
    except LdapError as e:
        audit(ad, "object.delete", dn, False, {"error": e.message})
        raise
    audit(ad, "object.delete", dn, True, {"recursive": recursive})
    return {"ok": True}


class MoveIn(BaseModel):
    dns: list[str]
    target: str


@router.post("/move")
def move(body: MoveIn, ad: AD = Depends(ad_dep)):
    results = []
    for dn in body.dns:
        rdn = adutil.split_dn(dn)[0]
        try:
            ad.rename(dn, rdn, body.target)
            audit(ad, "object.move", dn, True, {"to": body.target})
            results.append({"dn": dn, "ok": True, "new_dn": f"{rdn},{body.target}"})
        except LdapError as e:
            audit(ad, "object.move", dn, False, {"to": body.target, "error": e.message})
            results.append({"dn": dn, "ok": False, "error": e.message})
    return {"results": results}


class RenameIn(BaseModel):
    dn: str
    name: str
    display_name: bool = False


@router.post("/rename")
def rename(body: RenameIn, ad: AD = Depends(ad_dep)):
    key = adutil.split_dn(body.dn)[0].split("=")[0]
    new_rdn = f"{key}={adutil.escape_rdn(body.name)}"
    ad.rename(body.dn, new_rdn)
    new_dn = f"{new_rdn},{adutil.parent_dn(body.dn)}"
    if body.display_name:
        try:
            ad.modify(new_dn, {"displayName": ("replace", [body.name])})
        except LdapError:
            pass
    audit(ad, "object.rename", body.dn, True, {"new_dn": new_dn})
    return {"dn": new_dn}


@router.get("/search")
def search(filter: str = "(objectClass=*)", base: str = "", scope: str = "sub", attrs: str = "", limit: int = 500,
           ad: AD = Depends(ad_dep)):
    attr_list = [a.strip() for a in attrs.split(",") if a.strip()] or ["name", "objectClass", "description"]
    rows = ad.search(base or ad.base, filter, attrs=attr_list, scope=scope, limit=min(limit, 20000))
    return rows


@router.get("/resolve")
def resolve(q: str, types: str = "user,group,computer,contact,ou", base: str = "", limit: int = 30,
            ad: AD = Depends(ad_dep)):
    """Object picker: find objects by name, sAMAccountName, mail or UPN."""
    t = set(types.split(","))
    cls = []
    if "user" in t:
        cls.append("(&(objectCategory=person)(objectClass=user))")
    if "group" in t:
        cls.append("(objectClass=group)")
    if "computer" in t:
        cls.append("(objectClass=computer)")
    if "contact" in t:
        cls.append("(objectClass=contact)")
    if "ou" in t:
        cls.append("(objectClass=organizationalUnit)")
    if "container" in t:
        cls.append("(objectClass=container)")
    v = adutil.escape_filter(q.strip())
    name = f"(|(name={v}*)(sAMAccountName={v}*)(displayName={v}*)(mail={v}*)(userPrincipalName={v}*))" if v else "(name=*)"
    filt = f"(&(|{''.join(cls)}){name})"
    rows = ad.search(base or ad.base, filt, attrs=["name", "objectClass", "sAMAccountName", "displayName",
                                                     "mail", "description"], limit=limit)
    out = []
    for r in rows:
        s = summarize(r)
        s["sAMAccountName"] = adutil.first(r, "sAMAccountName", "")
        s["displayName"] = adutil.first(r, "displayName", "")
        s["mail"] = adutil.first(r, "mail", "")
        out.append(s)
    return out


# ------------------------------------------------------------------ security
_name_cache = {}
_name_lock = threading.Lock()


def resolve_sid(ad: AD, sid: str) -> str:
    if sid in sdmod.WELL_KNOWN_SIDS:
        return sdmod.WELL_KNOWN_SIDS[sid]
    key = (ad.dc.get("id"), sid)
    with _name_lock:
        if key in _name_cache:
            return _name_cache[key]
    name = sid
    try:
        e = ad.find_by_sid(sid)
        if e:
            sam = adutil.first(e, "sAMAccountName") or adutil.first(e, "name")
            name = f"{ad.info.get('netbios') or ad.info['domain']}\\{sam}"
    except LdapError:
        pass
    with _name_lock:
        _name_cache[key] = name
    return name


_guid_cache = {}


def guid_names(ad: AD) -> dict:
    """Map schema GUIDs and extended-right GUIDs to display names (cached per DC)."""
    key = ad.dc.get("id")
    c = _guid_cache.get(key)
    if c and time.time() - c[0] < 3600:
        return c[1]
    names = dict(sdmod.KNOWN_GUIDS)
    try:
        for e in ad.search(ad.info["schema_nc"], "(schemaIDGUID=*)", attrs=["lDAPDisplayName", "schemaIDGUID"],
                           scope="one", limit=20000):
            g = adutil.first(e, "schemaIDGUID")
            if isinstance(g, str):
                names.setdefault(g.lower(), adutil.first(e, "lDAPDisplayName"))
        for e in ad.search("CN=Extended-Rights," + ad.info["config_nc"], "(objectClass=controlAccessRight)",
                           attrs=["displayName", "rightsGuid"], scope="one", limit=5000):
            g = adutil.first(e, "rightsGuid")
            if isinstance(g, str) and g:
                names[g.strip("{}").lower()] = adutil.first(e, "displayName")
    except LdapError:
        pass
    _guid_cache[key] = (time.time(), names)
    return names


def _present_ace(ad, ace, gnames):
    a = dict(ace)
    a["trustee"] = resolve_sid(ad, ace["sid"]) if ace.get("sid") else ""
    a["rights"] = sdmod.mask_names(ace.get("mask", 0))
    a["flag_names"] = sdmod.flag_names(ace.get("flags", 0))
    a["inherited"] = bool(ace.get("flags", 0) & sdmod.ACE_FLAGS["INHERITED"])
    if ace.get("object_type"):
        a["object_type_name"] = gnames.get(ace["object_type"].lower(), ace["object_type"])
    if ace.get("inherited_object_type"):
        a["inherited_object_type_name"] = gnames.get(ace["inherited_object_type"].lower(), ace["inherited_object_type"])
    return a


@router.get("/security")
def get_security(dn: str, ad: AD = Depends(ad_dep)):
    blob = ad.get_sd(dn, 0x07)
    if not blob:
        raise HTTPException(404, "No security descriptor readable")
    sd = sdmod.parse(blob)
    gnames = guid_names(ad)
    return {
        "owner": sd["owner"], "owner_name": resolve_sid(ad, sd["owner"]) if sd["owner"] else "",
        "group": sd["group"],
        "control": sd["control"],
        "inheritance_disabled": bool(sd["control"] & sdmod.SE_DACL_PROTECTED),
        "protected_from_deletion": sdmod.is_protected_from_deletion(sd),
        "aces": [_present_ace(ad, a, gnames) for a in (sd["dacl"] or {}).get("aces", [])],
        "guids": [{"guid": k, "name": v} for k, v in sorted(gnames.items(), key=lambda x: (x[1] or "").lower())],
    }


class AceIn(BaseModel):
    type: str  # allow | deny | allow_object | deny_object
    sid: str = ""
    trustee_dn: str = ""
    mask: int
    flags: int = 0
    object_type: str | None = None
    inherited_object_type: str | None = None


class SecurityIn(BaseModel):
    dn: str
    add: list[AceIn] = []
    remove: list[int] = []  # indexes of explicit ACEs in current DACL
    inheritance_disabled: bool | None = None
    protected_from_deletion: bool | None = None


@router.put("/security")
def set_security(body: SecurityIn, ad: AD = Depends(ad_dep)):
    blob = ad.get_sd(body.dn, 0x04)
    sd = sdmod.parse(blob)
    dacl = sd["dacl"] or {"revision": 4, "aces": []}
    aces = list(dacl["aces"])
    for idx in sorted(set(body.remove), reverse=True):
        if 0 <= idx < len(aces):
            if aces[idx]["flags"] & sdmod.ACE_FLAGS["INHERITED"]:
                raise HTTPException(400, "Inherited entries cannot be removed - edit them on the parent")
            aces.pop(idx)
    for a in body.add:
        sid = a.sid
        if not sid and a.trustee_dn:
            e = ad.get(a.trustee_dn, ["objectSid"])
            sid = adutil.first(e, "objectSid") if e else ""
        if not sid:
            raise HTTPException(400, "Trustee not found")
        t = a.type
        if (a.object_type or a.inherited_object_type) and t in ("allow", "deny"):
            t += "_object"
        aces.append({"type": t, "type_id": sdmod.ACE_TYPE_IDS[t], "flags": a.flags & ~sdmod.ACE_FLAGS["INHERITED"],
                     "mask": a.mask, "sid": sid, "object_type": a.object_type,
                     "inherited_object_type": a.inherited_object_type})
    dacl["aces"] = sdmod.canonicalize(aces)
    sd["dacl"] = dacl
    control = sd["control"]
    if body.inheritance_disabled is not None:
        control = control | sdmod.SE_DACL_PROTECTED if body.inheritance_disabled else control & ~sdmod.SE_DACL_PROTECTED
        if body.inheritance_disabled:
            # keep a copy of inherited entries as explicit ones (like "Convert inherited permissions")
            for a in sd["dacl"]["aces"]:
                a["flags"] &= ~sdmod.ACE_FLAGS["INHERITED"]
    new_sd = {"revision": 1, "control": control, "owner": None, "group": None, "sacl": None, "dacl": sd["dacl"]}
    try:
        if body.add or body.remove or body.inheritance_disabled is not None:
            ad.set_sd(body.dn, sdmod.serialize(new_sd), 0x04)
        if body.protected_from_deletion is not None:
            apply_protection(ad, body.dn, body.protected_from_deletion)
    except LdapError as e:
        audit(ad, "object.security", body.dn, False, {"error": e.message})
        raise
    audit(ad, "object.security", body.dn, True,
          {"added": [a.dict() for a in body.add], "removed": body.remove,
           "inheritance_disabled": body.inheritance_disabled, "protected": body.protected_from_deletion})
    return get_security(body.dn, ad)


class ProtectIn(BaseModel):
    dn: str
    protect: bool


def _write_dacl(ad: AD, dn: str, sd: dict):
    new_sd = {"revision": 1, "control": sd["control"], "owner": None, "group": None, "sacl": None, "dacl": sd["dacl"]}
    ad.set_sd(dn, sdmod.serialize(new_sd), 0x04)


def apply_protection(ad: AD, dn: str, protect: bool):
    """Same as ADUC "Protect object from accidental deletion": deny Everyone
    Delete+Delete subtree on the object and, when protecting, deny Everyone
    Delete child objects on the parent (otherwise the parent's DELETE_CHILD
    right still allows the delete)."""
    sd = sdmod.parse(ad.get_sd(dn, 0x04))
    sdmod.set_protected_from_deletion(sd, protect)
    _write_dacl(ad, dn, sd)
    parent = adutil.parent_dn(dn)
    if protect and parent:
        psd = sdmod.parse(ad.get_sd(parent, 0x04))
        aces = psd["dacl"]["aces"]
        if not any(a["type"] == "deny" and a["sid"] == "S-1-1-0" and a["mask"] & 0x2
                   and not a["flags"] & sdmod.ACE_FLAGS["INHERITED"] for a in aces):
            aces.insert(0, {"type": "deny", "type_id": 1, "flags": 0, "mask": 0x2, "sid": "S-1-1-0"})
            psd["dacl"]["aces"] = sdmod.canonicalize(aces)
            _write_dacl(ad, parent, psd)


@router.post("/protect")
def protect(body: ProtectIn, ad: AD = Depends(ad_dep)):
    apply_protection(ad, body.dn, body.protect)
    audit(ad, "object.protect", body.dn, True, {"protect": body.protect})
    return {"ok": True}


# ------------------------------------------------------------------ schema
_schema_cache = {}


@router.get("/schema")
def schema(ad: AD = Depends(ad_dep)):
    key = ad.dc.get("id")
    c = _schema_cache.get(key)
    if c and time.time() - c[0] < 3600:
        return c[1]
    attrs = []
    for e in ad.search(ad.info["schema_nc"], "(objectClass=attributeSchema)",
                       attrs=["lDAPDisplayName", "attributeSyntax", "oMSyntax", "isSingleValued",
                              "systemOnly", "adminDescription", "rangeUpper"], scope="one", limit=20000):
        attrs.append({
            "name": adutil.first(e, "lDAPDisplayName"),
            "syntax": adutil.first(e, "attributeSyntax"),
            "om": adutil.first(e, "oMSyntax"),
            "single": adutil.first(e, "isSingleValued") == "TRUE",
            "system": adutil.first(e, "systemOnly") == "TRUE",
            "description": adutil.first(e, "adminDescription", ""),
        })
    classes = []
    for e in ad.search(ad.info["schema_nc"], "(objectClass=classSchema)",
                       attrs=["lDAPDisplayName", "objectClassCategory", "subClassOf", "mustContain",
                              "systemMustContain", "mayContain", "systemMayContain", "auxiliaryClass",
                              "systemAuxiliaryClass", "possSuperiors", "systemPossSuperiors"],
                       scope="one", limit=5000):
        a = e["attributes"]
        classes.append({
            "name": adutil.first(e, "lDAPDisplayName"),
            "category": adutil.first(e, "objectClassCategory"),
            "subClassOf": adutil.first(e, "subClassOf"),
            "must": a.get("mustContain", []) + a.get("systemMustContain", []),
            "may": a.get("mayContain", []) + a.get("systemMayContain", []),
            "aux": a.get("auxiliaryClass", []) + a.get("systemAuxiliaryClass", []),
        })
    result = {"attributes": sorted(attrs, key=lambda x: x["name"].lower()),
              "classes": sorted(classes, key=lambda x: x["name"].lower())}
    _schema_cache[key] = (time.time(), result)
    return result
