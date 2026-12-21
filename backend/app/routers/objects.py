"""Typed object management: users, groups, computers, contacts, OUs."""
import json

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import adutil, crypto, linked, msgraph, permissions
from ..adutil import UAC, GROUP_TYPE
from ..ldapconn import AD, LdapError
from ..sessions import ad_dep, audit
from .m365 import MsAccount, create_for_ad, preflight

router = APIRouter(prefix="/api", tags=["objects"])

LIST_ATTRS = {
    "user": ["name", "displayName", "sAMAccountName", "userPrincipalName", "mail", "title", "department",
             "userAccountControl", "lockoutTime", "lastLogonTimestamp", "whenCreated", "pwdLastSet",
             "accountExpires", "description", "objectClass", "telephoneNumber", "company", "manager"],
    "group": ["name", "sAMAccountName", "groupType", "description", "mail", "member", "whenCreated",
              "objectClass", "managedBy"],
    "computer": ["name", "dNSHostName", "operatingSystem", "operatingSystemVersion", "userAccountControl",
                 "lastLogonTimestamp", "whenCreated", "description", "objectClass", "managedBy", "location"],
    "contact": ["name", "displayName", "mail", "telephoneNumber", "company", "description", "objectClass"],
    "ou": ["name", "description", "objectClass", "gPLink", "gPOptions", "managedBy", "whenCreated"],
}
FILTERS = {
    "user": "(&(objectCategory=person)(objectClass=user))",
    "group": "(objectClass=group)",
    "computer": "(objectClass=computer)",
    "contact": "(objectClass=contact)",
    "ou": "(objectClass=organizationalUnit)",
}


def _uac(e):
    if e is None:
        raise LdapError("Object not found", status=404)
    try:
        return int(adutil.first(e, "userAccountControl", 0))
    except (TypeError, ValueError):
        return 0


def _row(kind, e):
    a = e["attributes"]
    row = {"dn": e["dn"], "name": adutil.first(e, "name") or adutil.rdn_value(e["dn"]),
           "ou": adutil.parent_dn(e["dn"])}
    for k in LIST_ATTRS[kind]:
        if k in ("member",):
            row["memberCount"] = len(a.get("member", []))
            continue
        if k == "objectClass":
            continue
        row[k] = adutil.first(e, k, "")
    if kind in ("user", "computer"):
        uac = _uac(e)
        row["enabled"] = not uac & UAC["ACCOUNTDISABLE"]
        computed = adutil.first(e, "msDS-User-Account-Control-Computed")
        if computed is not None and str(computed).lstrip("-").isdigit():
            row["locked"] = bool(int(computed) & UAC["LOCKOUT"])
        else:
            row["locked"] = str(adutil.first(e, "lockoutTime", "0") or "0") != "0"
        row["passwordNeverExpires"] = bool(uac & UAC["DONT_EXPIRE_PASSWORD"])
        row["lastLogon"] = adutil.filetime_to_iso(adutil.first(e, "lastLogonTimestamp", 0))
        row["pwdLastSet"] = adutil.filetime_to_iso(adutil.first(e, "pwdLastSet", 0))
        row["accountExpires"] = adutil.filetime_to_iso(adutil.first(e, "accountExpires", 0))
    if kind == "group":
        gt = int(adutil.first(e, "groupType", 0) or 0) & 0xFFFFFFFF
        row["security"] = bool(gt & GROUP_TYPE["SECURITY"])
        row["scope"] = ("Universal" if gt & GROUP_TYPE["UNIVERSAL"] else "Global" if gt & GROUP_TYPE["GLOBAL"]
                        else "Domain local" if gt & (GROUP_TYPE["DOMAIN_LOCAL"] | GROUP_TYPE["BUILTIN_LOCAL"]) else "")
    if kind == "ou":
        row["gpoLinks"] = len(adutil.parse_gplink(adutil.first(e, "gPLink", "")))
        row["blockInheritance"] = adutil.first(e, "gPOptions", "0") == "1"
    row["whenCreated"] = adutil.gentime_to_iso(adutil.first(e, "whenCreated", ""))
    return row


@router.get("/list/{kind}")
def list_objects(kind: str, q: str = "", base: str = "", scope: str = "sub", status: str = "all",
                 limit: int = 2000, ad: AD = Depends(ad_dep)):
    if kind not in FILTERS:
        raise HTTPException(404, "Unknown object type")
    parts = [FILTERS[kind]]
    if q.strip():
        v = adutil.escape_filter(q.strip())
        parts.append(f"(|(name=*{v}*)(sAMAccountName={v}*)(displayName=*{v}*)(mail={v}*)(userPrincipalName={v}*)"
                     f"(description=*{v}*))")
    if kind in ("user", "computer"):
        if status == "enabled":
            parts.append("(!(userAccountControl:1.2.840.113556.1.4.803:=2))")
        elif status == "disabled":
            parts.append("(userAccountControl:1.2.840.113556.1.4.803:=2)")
        elif status == "locked":
            parts.append("(lockoutTime>=1)")
        elif status == "neverexpires":
            parts.append("(userAccountControl:1.2.840.113556.1.4.803:=65536)")
    filt = "(&" + "".join(parts) + ")"
    rows = ad.search(base or ad.base, filt, attrs=LIST_ATTRS[kind], scope=scope, limit=min(limit, 50000))
    out = [_row(kind, r) for r in rows]
    if kind == "user" and status == "locked":
        out = [r for r in out if r["locked"]]
    out.sort(key=lambda r: (r.get("displayName") or r["name"] or "").lower())
    return out


# ================================================================== users
class NewUser(BaseModel):
    parent: str
    givenName: str = ""
    initials: str = ""
    sn: str = ""
    cn: str = ""
    displayName: str = ""
    sAMAccountName: str
    userPrincipalName: str = ""
    password: str = ""
    generate_password: bool = False
    must_change: bool = True
    enabled: bool = True
    password_never_expires: bool = False
    cannot_change_password: bool = False
    attributes: dict = {}
    groups: list[str] = []


def create_user(ad: AD, u: NewUser):
    """Create a user in three steps (add disabled -> set password -> set flags) so
    it works on both Windows AD and Samba. Returns (dn, generated_password)."""
    cn = u.cn or u.displayName or " ".join(x for x in [u.givenName, u.initials and u.initials + ".", u.sn] if x) \
        or u.sAMAccountName
    dn = f"CN={adutil.escape_rdn(cn)},{u.parent}"
    upn = u.userPrincipalName or f"{u.sAMAccountName}@{ad.info['domain']}"
    attrs = {
        "sAMAccountName": u.sAMAccountName,
        "userPrincipalName": upn,
        "givenName": u.givenName,
        "initials": u.initials,
        "sn": u.sn,
        "displayName": u.displayName or cn,
        "userAccountControl": str(UAC["NORMAL_ACCOUNT"] | UAC["ACCOUNTDISABLE"]),
    }
    for k, v in (u.attributes or {}).items():
        if v not in (None, "", []):
            attrs[k] = v
    ad.add(dn, ["top", "person", "organizationalPerson", "user"], attrs)
    password = u.password
    generated = None
    if u.generate_password or not password:
        password = generated = crypto.generate_password()
    try:
        ad.set_password(dn, password)
    except LdapError as e:
        # leave the disabled account in place so the admin can fix the password
        raise LdapError(f"User created (disabled) as {dn}, but setting the password failed: {e.message}")
    uac = UAC["NORMAL_ACCOUNT"]
    if not u.enabled:
        uac |= UAC["ACCOUNTDISABLE"]
    if u.password_never_expires:
        uac |= UAC["DONT_EXPIRE_PASSWORD"]
    changes = {"userAccountControl": ("replace", [str(uac)])}
    if u.must_change and not u.password_never_expires:
        changes["pwdLastSet"] = ("replace", ["0"])
    ad.modify(dn, changes)
    if u.cannot_change_password:
        _set_cannot_change_password(ad, dn, True)
    errors = []
    for g in u.groups:
        try:
            ad.modify(g, {"member": ("add", [dn])})
        except LdapError as e:
            errors.append(f"{g}: {e.message}")
    return dn, generated, errors


def _set_cannot_change_password(ad: AD, dn: str, deny: bool):
    from .. import sd as sdmod
    change_pw = "ab721a53-1e2f-11d0-9819-00aa0040529b"
    sd = sdmod.parse(ad.get_sd(dn, 0x04))
    aces = [a for a in sd["dacl"]["aces"] if not (a.get("object_type") == change_pw and a["sid"] in ("S-1-1-0", "S-1-5-10")
                                                  and not a["flags"] & 0x10)]
    for sid in ("S-1-1-0", "S-1-5-10"):
        aces.append({"type": "deny_object" if deny else "allow_object", "type_id": 6 if deny else 5, "flags": 0,
                     "mask": 0x100, "sid": sid, "object_type": change_pw, "inherited_object_type": None})
    sd["dacl"]["aces"] = sdmod.canonicalize(aces)
    ad.set_sd(dn, sdmod.serialize({"revision": 1, "control": sd["control"], "owner": None, "group": None,
                                   "sacl": None, "dacl": sd["dacl"]}), 0x04)


class NewUserIn(NewUser):
    microsoft: MsAccount | None = None   # also create a Microsoft 365 account
    accounts: dict[str, linked.MailAccount] = {}   # and/or one at "google" or on the mail server ("stalwart")
    same_password: bool = True           # give them the AD account's first password


def with_microsoft(ad: AD, u: NewUser, ms: MsAccount) -> list:
    """Check the Microsoft half before AD is touched, and fill it in from the AD user. Returns warnings."""
    permissions.require(ad.session, "m365.manage")
    ms.displayName = ms.displayName or u.displayName or " ".join(x for x in (u.givenName, u.sn) if x) or u.sAMAccountName
    ms.givenName, ms.surname = u.givenName, u.sn
    ms.jobTitle, ms.department = str(u.attributes.get("title") or ""), str(u.attributes.get("department") or "")
    ms.must_change, ms.enabled = u.must_change, u.enabled
    warnings = preflight(msgraph.config_or_error(), ms, with_ad=True)
    u.attributes = {**u.attributes, "mail": ms.address}
    return warnings


@router.post("/users")
def new_user(body: NewUserIn, ad: AD = Depends(ad_dep)):
    ms_warnings = with_microsoft(ad, body, body.microsoft) if body.microsoft else []
    warnings = linked.prepare(ad, body, body.accounts, mail_set=bool(body.microsoft))
    try:
        dn, generated, errors = create_user(ad, body)
    except LdapError as e:
        audit(ad, "user.create", body.sAMAccountName, False, {"error": e.message})
        raise
    audit(ad, "user.create", dn, True, {"groups": body.groups, "group_errors": errors})
    out = {"dn": dn, "password": generated, "warnings": errors}
    if body.microsoft:
        if body.same_password:
            body.microsoft.password = generated or body.password
        out["microsoft"] = create_for_ad(ad, body.microsoft, dn, ms_warnings)
    out["accounts"] = linked.create(ad, body.accounts, dn, (generated or body.password) if body.same_password else "", warnings)
    return out


class LinkedRef(BaseModel):
    provider: str
    id: str


class ResetPw(BaseModel):
    dn: str
    ad: bool = True                 # the AD password itself
    also: list[LinkedRef] = []      # and/or these accounts of the same person, all with the same new password
    password: str = ""
    generate: bool = False
    must_change: bool = True
    unlock: bool = True


@router.post("/users/reset-password")
def reset_password(body: ResetPw, ad: AD = Depends(ad_dep)):
    pw = crypto.generate_password() if body.generate or not body.password else body.password
    made_up = pw if (body.generate or not body.password) else None
    if not body.ad:
        if not body.also:
            raise HTTPException(400, "Choose at least one account")
        return {"ok": True, "password": made_up, "accounts": [linked.set_password(ad, body.dn, x.provider, x.id, pw, body.must_change) for x in body.also]}
    try:
        ad.set_password(body.dn, pw)
        changes = {"pwdLastSet": ("replace", ["0" if body.must_change else "-1"])}
        if body.unlock:
            changes["lockoutTime"] = ("replace", ["0"])
        ad.modify(body.dn, changes)
    except LdapError as e:
        audit(ad, "user.reset_password", body.dn, False, {"error": e.message})
        raise
    audit(ad, "user.reset_password", body.dn, True, {"must_change": body.must_change})
    return {"ok": True, "password": made_up, "accounts": [linked.set_password(ad, body.dn, x.provider, x.id, pw, body.must_change) for x in body.also]}


class Dns(BaseModel):
    dns: list[str]


class EnableIn(BaseModel):
    dns: list[str]
    enabled: bool


def set_enabled(ad: AD, dn: str, enabled: bool):
    e = ad.get(dn, ["userAccountControl"])
    uac = _uac(e)
    uac = uac & ~UAC["ACCOUNTDISABLE"] if enabled else uac | UAC["ACCOUNTDISABLE"]
    ad.modify(dn, {"userAccountControl": ("replace", [str(uac)])})


def _bulk(ad, dns, action, fn):
    results = []
    for dn in dns:
        try:
            fn(dn)
            audit(ad, action, dn, True)
            results.append({"dn": dn, "ok": True})
        except LdapError as e:
            audit(ad, action, dn, False, {"error": e.message})
            results.append({"dn": dn, "ok": False, "error": e.message})
    return {"results": results}


@router.post("/accounts/enable")
def enable(body: EnableIn, ad: AD = Depends(ad_dep)):
    return _bulk(ad, body.dns, "account.enable" if body.enabled else "account.disable",
                 lambda dn: set_enabled(ad, dn, body.enabled))


@router.post("/users/unlock")
def unlock(body: Dns, ad: AD = Depends(ad_dep)):
    return _bulk(ad, body.dns, "user.unlock", lambda dn: ad.modify(dn, {"lockoutTime": ("replace", ["0"])}))


class DeleteIn(BaseModel):
    dns: list[str]
    recursive: bool = False


@router.post("/objects/delete")
def bulk_delete(body: DeleteIn, ad: AD = Depends(ad_dep)):
    return _bulk(ad, body.dns, "object.delete", lambda dn: ad.delete(dn, body.recursive))


class FlagsIn(BaseModel):
    dn: str
    flags: dict  # {"DONT_EXPIRE_PASSWORD": true, ...}
    cannot_change_password: bool | None = None
    must_change: bool | None = None


@router.post("/accounts/flags")
def set_flags(body: FlagsIn, ad: AD = Depends(ad_dep)):
    e = ad.get(body.dn, ["userAccountControl"])
    uac = _uac(e)
    for name, on in body.flags.items():
        if name not in UAC:
            raise HTTPException(400, f"Unknown flag {name}")
        uac = uac | UAC[name] if on else uac & ~UAC[name]
    ad.modify(body.dn, {"userAccountControl": ("replace", [str(uac)])})
    if body.must_change is not None:
        ad.modify(body.dn, {"pwdLastSet": ("replace", ["0" if body.must_change else "-1"])})
    if body.cannot_change_password is not None:
        _set_cannot_change_password(ad, body.dn, body.cannot_change_password)
    audit(ad, "account.flags", body.dn, True, body.dict())
    return {"ok": True, "userAccountControl": uac}


class DelegationIn(BaseModel):
    dn: str
    mode: str  # none | unconstrained | constrained
    any_protocol: bool = False  # constrained: protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION)
    services: list[str] = []   # constrained: SPNs, e.g. cifs/fs01.corp.example.com


@router.post("/accounts/delegation")
def set_delegation(body: DelegationIn, ad: AD = Depends(ad_dep)):
    """Same choices as the ADUC Delegation tab."""
    if body.mode not in ("none", "unconstrained", "constrained"):
        raise HTTPException(400, "mode must be none, unconstrained or constrained")
    services = [s.strip() for s in body.services if s.strip()]
    for s in services:
        if "/" not in s:
            raise HTTPException(400, f"“{s}” is not a service principal name (expected service/host, e.g. cifs/fs01.example.com)")
    if body.mode == "constrained" and not services:
        raise HTTPException(400, "Add at least one service for constrained delegation")
    e = ad.get(body.dn, ["userAccountControl", "msDS-AllowedToDelegateTo"])
    uac = _uac(e)
    if uac & (UAC["SERVER_TRUST_ACCOUNT"] | UAC["PARTIAL_SECRETS_ACCOUNT"]):
        raise HTTPException(400, "Delegation settings of domain controller accounts are managed by AD")
    uac &= ~(UAC["TRUSTED_FOR_DELEGATION"] | UAC["TRUSTED_TO_AUTH_FOR_DELEGATION"])
    if body.mode == "unconstrained":
        uac |= UAC["TRUSTED_FOR_DELEGATION"]
    elif body.mode == "constrained" and body.any_protocol:
        uac |= UAC["TRUSTED_TO_AUTH_FOR_DELEGATION"]
    changes = {"userAccountControl": ("replace", [str(uac)])}
    if body.mode == "constrained":
        changes["msDS-AllowedToDelegateTo"] = ("replace", services)
    elif e["attributes"].get("msDS-AllowedToDelegateTo"):
        changes["msDS-AllowedToDelegateTo"] = ("replace", [])
    ad.modify(body.dn, changes)
    audit(ad, "account.delegation", body.dn, True, {"mode": body.mode, "any_protocol": body.any_protocol, "services": services})
    return {"ok": True}


class ExpiresIn(BaseModel):
    dn: str
    expires: str | None = None  # ISO date or null for never


@router.post("/accounts/expires")
def set_expires(body: ExpiresIn, ad: AD = Depends(ad_dep)):
    val = str(adutil.iso_to_filetime(body.expires)) if body.expires else "9223372036854775807"
    ad.modify(body.dn, {"accountExpires": ("replace", [val])})
    audit(ad, "account.expires", body.dn, True, {"expires": body.expires})
    return {"ok": True}


@router.get("/accounts/details")
def account_details(dn: str, ad: AD = Depends(ad_dep)):
    """Computed account status for the properties panel."""
    e = ad.get(dn, ["userAccountControl", "msDS-User-Account-Control-Computed", "pwdLastSet", "lastLogonTimestamp",
                    "lockoutTime", "badPwdCount", "badPasswordTime", "accountExpires",
                    "msDS-UserPasswordExpiryTimeComputed", "logonCount", "msDS-ResultantPSO", "whenCreated",
                    "whenChanged", "objectSid", "objectGUID", "primaryGroupID", "objectClass",
                    "msDS-AllowedToDelegateTo"])
    if not e:
        raise HTTPException(404, "not found")
    uac = _uac(e)
    computed = int(adutil.first(e, "msDS-User-Account-Control-Computed", 0) or 0)
    from .. import sd as sdmod
    cannot_change = False
    try:
        s = sdmod.parse(ad.get_sd(dn, 0x04))
        cannot_change = any(a["type"] == "deny_object" and a.get("object_type") == "ab721a53-1e2f-11d0-9819-00aa0040529b"
                            for a in s["dacl"]["aces"])
    except Exception:
        pass
    primary_group = None
    pg = adutil.first(e, "primaryGroupID")
    if pg and ad.info.get("domain_sid"):
        g = ad.find_by_sid(f"{ad.info['domain_sid']}-{pg}")
        primary_group = g["dn"] if g else None
    classes = [c.lower() for c in e["attributes"].get("objectClass", [])]
    if uac & UAC["PARTIAL_SECRETS_ACCOUNT"]:
        account_kind = "rodc"
    elif uac & UAC["SERVER_TRUST_ACCOUNT"]:
        account_kind = "dc"
    elif "computer" in classes:
        account_kind = "computer"
    else:
        account_kind = "user"
    if uac & UAC["TRUSTED_FOR_DELEGATION"]:
        delegation = "unconstrained"
    elif e["attributes"].get("msDS-AllowedToDelegateTo"):
        delegation = "constrained"
    else:
        delegation = "none"
    return {
        "account_kind": account_kind,
        "delegation": delegation,
        "delegation_any_protocol": bool(uac & UAC["TRUSTED_TO_AUTH_FOR_DELEGATION"]),
        "allowed_to_delegate_to": e["attributes"].get("msDS-AllowedToDelegateTo", []),
        "flags": {k: bool(uac & v) for k, v in UAC.items()},
        "userAccountControl": uac,
        "locked": bool(computed & UAC["LOCKOUT"]),
        "password_expired": bool(computed & UAC["PASSWORD_EXPIRED"]),
        "must_change": adutil.first(e, "pwdLastSet") == "0",
        "cannot_change_password": cannot_change,
        "pwdLastSet": adutil.filetime_to_iso(adutil.first(e, "pwdLastSet", 0)),
        "passwordExpires": adutil.filetime_to_iso(adutil.first(e, "msDS-UserPasswordExpiryTimeComputed", 0)),
        "lastLogon": adutil.filetime_to_iso(adutil.first(e, "lastLogonTimestamp", 0)),
        "badPasswordTime": adutil.filetime_to_iso(adutil.first(e, "badPasswordTime", 0)),
        "badPwdCount": adutil.first(e, "badPwdCount", "0"),
        "logonCount": adutil.first(e, "logonCount", "0"),
        "accountExpires": adutil.filetime_to_iso(adutil.first(e, "accountExpires", 0)),
        "resultantPSO": adutil.first(e, "msDS-ResultantPSO"),
        "objectSid": adutil.first(e, "objectSid"),
        "objectGUID": adutil.first(e, "objectGUID"),
        "primaryGroup": primary_group,
        "whenCreated": adutil.gentime_to_iso(adutil.first(e, "whenCreated", "")),
        "whenChanged": adutil.gentime_to_iso(adutil.first(e, "whenChanged", "")),
    }


# ================================================================== membership
class MembersIn(BaseModel):
    group: str
    add: list[str] = []
    remove: list[str] = []


@router.post("/groups/members")
def group_members(body: MembersIn, ad: AD = Depends(ad_dep)):
    errors = []
    for dn in body.add:
        try:
            ad.modify(body.group, {"member": ("add", [dn])})
            audit(ad, "group.add_member", body.group, True, {"member": dn})
        except LdapError as e:
            errors.append({"dn": dn, "error": e.message})
            audit(ad, "group.add_member", body.group, False, {"member": dn, "error": e.message})
    for dn in body.remove:
        try:
            ad.modify(body.group, {"member": ("delete", [dn])})
            audit(ad, "group.remove_member", body.group, True, {"member": dn})
        except LdapError as e:
            errors.append({"dn": dn, "error": e.message})
            audit(ad, "group.remove_member", body.group, False, {"member": dn, "error": e.message})
    return {"ok": not errors, "errors": errors}


class MemberOfIn(BaseModel):
    dn: str
    add: list[str] = []
    remove: list[str] = []


@router.post("/objects/memberof")
def member_of(body: MemberOfIn, ad: AD = Depends(ad_dep)):
    errors = []
    for g in body.add:
        try:
            ad.modify(g, {"member": ("add", [body.dn])})
            audit(ad, "group.add_member", g, True, {"member": body.dn})
        except LdapError as e:
            errors.append({"dn": g, "error": e.message})
    for g in body.remove:
        try:
            ad.modify(g, {"member": ("delete", [body.dn])})
            audit(ad, "group.remove_member", g, True, {"member": body.dn})
        except LdapError as e:
            errors.append({"dn": g, "error": e.message})
    return {"ok": not errors, "errors": errors}


@router.get("/objects/members")
def get_members(dn: str, ad: AD = Depends(ad_dep)):
    from .directory import summarize
    e = ad.get(dn, ["member", "objectSid"])
    if not e:
        raise HTTPException(404, "not found")
    members = []
    for m in e["attributes"].get("member", []):
        o = ad.get(m, ["name", "objectClass", "sAMAccountName", "displayName", "mail"])
        if o:
            s = summarize(o)
            s["sAMAccountName"] = adutil.first(o, "sAMAccountName", "")
            s["displayName"] = adutil.first(o, "displayName", "")
            s["mail"] = adutil.first(o, "mail", "")
            members.append(s)
        else:
            members.append({"dn": m, "name": adutil.rdn_value(m), "kind": "other"})
    # members via primaryGroupID (e.g. Domain Users)
    sid = adutil.first(e, "objectSid")
    if sid:
        rid = sid.rsplit("-", 1)[-1]
        for p in ad.search(ad.base, f"(primaryGroupID={rid})", attrs=["name", "objectClass", "sAMAccountName"],
                           limit=5000):
            s = summarize(p)
            s["primary"] = True
            members.append(s)
    return members


@router.get("/objects/memberof")
def get_member_of(dn: str, nested: bool = False, ad: AD = Depends(ad_dep)):
    if nested:
        rows = ad.search(ad.base, f"(member:1.2.840.113556.1.4.1941:={adutil.escape_filter(dn)})",
                         attrs=["name", "objectClass", "description", "groupType"], limit=5000)
    else:
        e = ad.get(dn, ["memberOf"])
        rows = []
        for g in (e or {"attributes": {}})["attributes"].get("memberOf", []):
            o = ad.get(g, ["name", "objectClass", "description", "groupType"])
            if o:
                rows.append(o)
    from .directory import summarize
    return [summarize(r) for r in rows]


# ================================================================== groups
class NewGroup(BaseModel):
    parent: str
    name: str
    sAMAccountName: str = ""
    scope: str = "global"  # global | domainlocal | universal
    security: bool = True
    description: str = ""
    mail: str = ""
    members: list[str] = []


def group_type_value(scope: str, security: bool) -> int:
    v = {"global": GROUP_TYPE["GLOBAL"], "domainlocal": GROUP_TYPE["DOMAIN_LOCAL"],
         "universal": GROUP_TYPE["UNIVERSAL"]}[scope]
    if security:
        v |= GROUP_TYPE["SECURITY"]
    # groupType is a signed 32-bit integer
    return v - (1 << 32) if v & 0x80000000 else v


@router.post("/groups")
def new_group(body: NewGroup, ad: AD = Depends(ad_dep)):
    dn = f"CN={adutil.escape_rdn(body.name)},{body.parent}"
    try:
        ad.add(dn, ["top", "group"], {
            "sAMAccountName": body.sAMAccountName or body.name,
            "groupType": str(group_type_value(body.scope, body.security)),
            "description": body.description,
            "mail": body.mail,
        })
        for m in body.members:
            ad.modify(dn, {"member": ("add", [m])})
    except LdapError as e:
        audit(ad, "group.create", dn, False, {"error": e.message})
        raise
    audit(ad, "group.create", dn, True, {"scope": body.scope, "security": body.security})
    return {"dn": dn}


class GroupTypeIn(BaseModel):
    dn: str
    scope: str
    security: bool


@router.post("/groups/type")
def change_group_type(body: GroupTypeIn, ad: AD = Depends(ad_dep)):
    # AD only allows some scope transitions directly; going global<->domainlocal goes via universal.
    e = ad.get(body.dn, ["groupType"])
    if not e:
        raise HTTPException(404, "Group not found")
    cur = int(adutil.first(e, "groupType", 0)) & 0xFFFFFFFF
    target = group_type_value(body.scope, body.security)
    cur_scope = "universal" if cur & 8 else "global" if cur & 2 else "domainlocal"
    if cur_scope != body.scope and "universal" not in (cur_scope, body.scope):
        ad.modify(body.dn, {"groupType": ("replace", [str(group_type_value("universal", bool(cur & 0x80000000)))])})
    ad.modify(body.dn, {"groupType": ("replace", [str(target)])})
    audit(ad, "group.type", body.dn, True, body.dict())
    return {"ok": True}


# ================================================================== computers
class NewComputer(BaseModel):
    parent: str
    name: str
    description: str = ""
    managedBy: str = ""


@router.post("/computers")
def new_computer(body: NewComputer, ad: AD = Depends(ad_dep)):
    name = body.name.upper()
    dn = f"CN={adutil.escape_rdn(name)},{body.parent}"
    try:
        ad.add(dn, ["top", "person", "organizationalPerson", "user", "computer"], {
            "sAMAccountName": name + "$",
            "userAccountControl": str(UAC["WORKSTATION_TRUST_ACCOUNT"] | UAC["PASSWD_NOTREQD"]),
            "description": body.description,
            "managedBy": body.managedBy,
            "dNSHostName": f"{name.lower()}.{ad.info['domain']}",
        })
    except LdapError as e:
        audit(ad, "computer.create", dn, False, {"error": e.message})
        raise
    audit(ad, "computer.create", dn, True)
    return {"dn": dn}


@router.post("/computers/reset")
def reset_computer(body: Dns, ad: AD = Depends(ad_dep)):
    def fn(dn):
        e = ad.get(dn, ["sAMAccountName"])
        name = (adutil.first(e, "sAMAccountName") or "").rstrip("$").lower()
        ad.set_password(dn, name)
    return _bulk(ad, body.dns, "computer.reset_account", fn)


@router.get("/computers/laps")
def laps(dn: str, ad: AD = Depends(ad_dep)):
    e = ad.get(dn, ["ms-Mcs-AdmPwd", "ms-Mcs-AdmPwdExpirationTime", "msLAPS-Password",
                    "msLAPS-PasswordExpirationTime", "msLAPS-EncryptedPassword"])
    if not e:
        raise HTTPException(404, "not found")
    out = {"legacy": None, "windows": None, "encrypted": False}
    if adutil.first(e, "ms-Mcs-AdmPwd"):
        out["legacy"] = {"password": adutil.first(e, "ms-Mcs-AdmPwd"),
                         "expires": adutil.filetime_to_iso(adutil.first(e, "ms-Mcs-AdmPwdExpirationTime", 0))}
    raw = adutil.first(e, "msLAPS-Password")
    if raw:
        try:
            j = json.loads(raw)
            out["windows"] = {"account": j.get("n"), "password": j.get("p"),
                              "updated": j.get("t"),
                              "expires": adutil.filetime_to_iso(adutil.first(e, "msLAPS-PasswordExpirationTime", 0))}
        except ValueError:
            out["windows"] = {"password": raw}
    if e["attributes"].get("msLAPS-EncryptedPassword"):
        out["encrypted"] = True
    audit(ad, "computer.laps_read", dn, True)
    return out


# ================================================================== contacts & OUs
class NewContact(BaseModel):
    parent: str
    givenName: str = ""
    sn: str = ""
    displayName: str = ""
    mail: str = ""
    attributes: dict = {}


@router.post("/contacts")
def new_contact(body: NewContact, ad: AD = Depends(ad_dep)):
    cn = body.displayName or f"{body.givenName} {body.sn}".strip()
    dn = f"CN={adutil.escape_rdn(cn)},{body.parent}"
    attrs = {"givenName": body.givenName, "sn": body.sn, "displayName": cn, "mail": body.mail}
    attrs.update(body.attributes or {})
    ad.add(dn, ["top", "person", "organizationalPerson", "contact"], attrs)
    audit(ad, "contact.create", dn, True)
    return {"dn": dn}


class NewOU(BaseModel):
    parent: str
    name: str
    description: str = ""
    protect: bool = True


@router.post("/ous")
def new_ou(body: NewOU, ad: AD = Depends(ad_dep)):
    dn = f"OU={adutil.escape_rdn(body.name)},{body.parent}"
    ad.add(dn, ["top", "organizationalUnit"], {"description": body.description})
    warning = None
    if body.protect:
        try:
            from .directory import apply_protection
            apply_protection(ad, dn, True)
        except LdapError as e:
            warning = f"OU created but could not be protected from deletion: {e.message}"
    audit(ad, "ou.create", dn, True, {"protect": body.protect, "warning": warning})
    return {"dn": dn, "warning": warning}


@router.get("/ous/tree")
def ou_tree(ad: AD = Depends(ad_dep)):
    """Flat list of all OUs and top-level containers for pickers/trees."""
    rows = ad.search(ad.base, "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain))",
                     attrs=["name", "objectClass", "description"], limit=20000)
    out = [{"dn": ad.base, "name": ad.info["domain"], "parent": None, "kind": "domain"}]
    for r in rows:
        classes = [c.lower() for c in r["attributes"].get("objectClass", [])]
        parent = adutil.parent_dn(r["dn"])
        # skip deep system containers to keep the tree readable
        if "container" in classes and parent.lower() != ad.base.lower():
            continue
        if "CN=System," in r["dn"] and r["dn"].lower() != ("cn=system," + ad.base).lower():
            continue
        out.append({"dn": r["dn"], "name": adutil.first(r, "name"), "parent": parent,
                    "kind": "ou" if "organizationalunit" in classes else "container"})
    return out
