"""Domain-wide features: info, password policies (default + fine-grained), FSMO,
sites & subnets, trusts, AD Recycle Bin, DNS (read via LDAP)."""
import base64
import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import adutil, dcstore, dnsrecord
from ..ldapconn import AD, CTRL_SHOW_DELETED, LdapError, connect
from ..sessions import ad_dep, audit, service_account

router = APIRouter(prefix="/api/domain", tags=["domain"])

FUNCTIONAL = {"0": "2000", "1": "2003 interim", "2": "2003", "3": "2008", "4": "2008 R2", "5": "2012",
              "6": "2012 R2", "7": "2016", "10": "2025"}


def _server_from_ntds(dn: str) -> str:
    parts = adutil.parse_dn(dn or "")
    return parts[1][1] if len(parts) > 1 else ""


def fsmo_holders(ad: AD):
    roles = {
        "schema": ad.info["schema_nc"],
        "naming": "CN=Partitions," + ad.info["config_nc"],
        "pdc": ad.base,
        "rid": "CN=RID Manager$,CN=System," + ad.base,
        "infrastructure": "CN=Infrastructure," + ad.base,
        "domaindns": "CN=Infrastructure,DC=DomainDnsZones," + ad.base,
        "forestdns": "CN=Infrastructure,DC=ForestDnsZones," + (ad.info["root_nc"] or ad.base),
    }
    out = {}
    for role, dn in roles.items():
        try:
            e = ad.get(dn, ["fSMORoleOwner"])
        except LdapError:
            e = None
        owner = adutil.first(e, "fSMORoleOwner", "") if e else ""
        out[role] = {"owner_dn": owner, "server": _server_from_ntds(owner), "object": dn}
    return out


@router.get("/info")
def info(ad: AD = Depends(ad_dep)):
    root = ad.rootdse()["attributes"]
    dom = ad.get(ad.base, ["objectSid", "msDS-Behavior-Version", "whenCreated", "ms-DS-MachineAccountQuota",
                           "lockoutThreshold", "minPwdLength", "maxPwdAge"])
    counts = {}
    for kind, filt in {"users": "(&(objectCategory=person)(objectClass=user))",
                       "disabled_users": "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))",
                       "locked_users": "(&(objectCategory=person)(objectClass=user)(lockoutTime>=1))",
                       "groups": "(objectClass=group)", "computers": "(objectClass=computer)",
                       "ous": "(objectClass=organizationalUnit)", "contacts": "(objectClass=contact)"}.items():
        try:
            counts[kind] = len(ad.search(ad.base, filt, attrs=["1.1"], limit=100000))
        except LdapError:
            counts[kind] = None
    dcs = ad.search(ad.base, "(userAccountControl:1.2.840.113556.1.4.803:=8192)",
                    attrs=["name", "dNSHostName", "operatingSystem", "operatingSystemVersion"], limit=500)
    recycle = False
    try:
        part = ad.get("CN=Partitions," + ad.info["config_nc"], ["msDS-EnabledFeature"])
        recycle = any("Recycle Bin Feature" in f for f in part["attributes"].get("msDS-EnabledFeature", []))
    except (LdapError, TypeError):
        pass
    return {
        "domain": ad.info["domain"], "netbios": ad.info["netbios"], "base": ad.base,
        "domain_sid": ad.info["domain_sid"], "forest": adutil.dn_to_domain(ad.info["root_nc"] or ad.base),
        "domain_level": FUNCTIONAL.get(str(root.get("domainFunctionality", ["?"])[0]), "?"),
        "forest_level": FUNCTIONAL.get(str(root.get("forestFunctionality", ["?"])[0]), "?"),
        "dc_level": FUNCTIONAL.get(str(root.get("domainControllerFunctionality", ["?"])[0]), "?"),
        "connected_dc": root.get("dnsHostName", [""])[0],
        "machine_account_quota": adutil.first(dom, "ms-DS-MachineAccountQuota") if dom else None,
        "created": adutil.gentime_to_iso(adutil.first(dom, "whenCreated", "")) if dom else None,
        "counts": counts,
        "domain_controllers": [{"name": adutil.first(d, "name"), "host": adutil.first(d, "dNSHostName"),
                                "os": f"{adutil.first(d, 'operatingSystem', '')} {adutil.first(d, 'operatingSystemVersion', '')}".strip()}
                               for d in dcs],
        "fsmo": fsmo_holders(ad),
        "recycle_bin": recycle,
    }


# --------------------------------------------------------------- sign-in name suffixes (UPN suffixes)
# Extra names people can sign in with, e.g. john@ad.example.org on the domain ad.example.com. They live on the
# forest's Partitions container (like "Alternative UPN suffixes" in AD Domains and Trusts).
_SUFFIX_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _partitions(ad: AD) -> str:
    return "CN=Partitions," + ad.info["config_nc"]


def upn_suffixes(ad: AD) -> list[str]:
    """The domain's extra UPN suffixes (lower case, sorted). Remembered so sign-in can route them before anyone is signed in."""
    try:
        part = ad.get(_partitions(ad), ["uPNSuffixes"])
    except LdapError:
        return []
    vals = sorted({str(v).strip().lower().strip(".") for v in ((part or {}).get("attributes") or {}).get("uPNSuffixes", []) if str(v).strip()})
    dcstore.remember_suffixes(ad.info["domain"], vals)
    return vals


@router.get("/upn-suffixes")
def get_upn_suffixes(ad: AD = Depends(ad_dep)):
    domain = ad.info["domain"].lower()
    extra = [s for s in upn_suffixes(ad) if s != domain]
    return {"domain": domain, "suffixes": extra, "all": [domain, *extra]}


class SuffixesIn(BaseModel):
    suffixes: list[str]
    force: bool = False  # remove a suffix even though accounts still use it


@router.put("/upn-suffixes")
def put_upn_suffixes(body: SuffixesIn, ad: AD = Depends(ad_dep)):
    domain = ad.info["domain"].lower()
    clean: list[str] = []
    for raw in body.suffixes:
        s = raw.strip().lower().strip(".")
        if not s or s == domain or s in clean:
            continue
        if not _SUFFIX_RE.match(s):
            raise HTTPException(400, f"'{raw.strip()}' isn't a DNS-style name (like ad.example.org)")
        clean.append(s)
    before = upn_suffixes(ad)
    removed = [s for s in before if s not in clean]
    if removed and not body.force:
        in_use = []
        for s in removed:
            n = len(ad.search(ad.base, f"(userPrincipalName=*@{adutil.escape_filter(s)})", attrs=["1.1"], limit=10000))
            if n:
                in_use.append(f"{s} ({n} account{'s' if n != 1 else ''})")
        if in_use:
            raise HTTPException(409, "Still used as the sign-in name of: " + ", ".join(in_use)
                                + ". Those people couldn't sign in with it any more. Change their sign-in names first, or remove it anyway.")
    try:
        ad.modify(_partitions(ad), {"uPNSuffixes": ("replace", clean)})
    except LdapError as e:
        audit(ad, "domain.upn_suffixes", domain, False, {"suffixes": clean, "error": e.message})
        if "insufficientAccessRights" in e.message or "Access denied" in e.message:
            raise HTTPException(403, "Changing sign-in name suffixes needs Enterprise Admin rights (it's a forest-wide setting).")
        raise HTTPException(e.status, e.message)
    dcstore.remember_suffixes(ad.info["domain"], clean)
    audit(ad, "domain.upn_suffixes", domain, True, {"added": [s for s in clean if s not in before], "removed": removed})
    return {"domain": domain, "suffixes": clean, "all": [domain, *clean]}


# --------------------------------------------------------------- password policy
POLICY_ATTRS =["minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge", "pwdProperties",
                "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow"]


@router.get("/password-policy")
def get_policy(ad: AD = Depends(ad_dep)):
    e = ad.get(ad.base, POLICY_ATTRS)
    props = int(adutil.first(e, "pwdProperties", 0) or 0)
    return {
        "minPwdLength": int(adutil.first(e, "minPwdLength", 0) or 0),
        "pwdHistoryLength": int(adutil.first(e, "pwdHistoryLength", 0) or 0),
        "maxPwdAgeDays": adutil.interval_to_seconds(adutil.first(e, "maxPwdAge", 0)) // 86400,
        "minPwdAgeDays": adutil.interval_to_seconds(adutil.first(e, "minPwdAge", 0)) // 86400,
        "complexity": bool(props & 1),
        "reversibleEncryption": bool(props & 16),
        "lockoutThreshold": int(adutil.first(e, "lockoutThreshold", 0) or 0),
        "lockoutDurationMinutes": adutil.interval_to_seconds(adutil.first(e, "lockoutDuration", 0)) // 60,
        "lockoutWindowMinutes": adutil.interval_to_seconds(adutil.first(e, "lockOutObservationWindow", 0)) // 60,
        "dc_type": ad.dc.get("type"),
    }


class PolicyIn(BaseModel):
    minPwdLength: int
    pwdHistoryLength: int
    maxPwdAgeDays: int
    minPwdAgeDays: int
    complexity: bool
    reversibleEncryption: bool = False
    lockoutThreshold: int
    lockoutDurationMinutes: int
    lockoutWindowMinutes: int


@router.put("/password-policy")
def set_policy(body: PolicyIn, ad: AD = Depends(ad_dep)):
    cur = ad.get(ad.base, ["pwdProperties"])
    props = int(adutil.first(cur, "pwdProperties", 0) or 0)
    props = props | 1 if body.complexity else props & ~1
    props = props | 16 if body.reversibleEncryption else props & ~16
    never = "-9223372036854775808"
    changes = {
        "minPwdLength": ("replace", [str(body.minPwdLength)]),
        "pwdHistoryLength": ("replace", [str(body.pwdHistoryLength)]),
        "maxPwdAge": ("replace", [str(adutil.seconds_to_interval(body.maxPwdAgeDays * 86400)) if body.maxPwdAgeDays else never]),
        "minPwdAge": ("replace", [str(adutil.seconds_to_interval(body.minPwdAgeDays * 86400))]),
        "pwdProperties": ("replace", [str(props)]),
        "lockoutThreshold": ("replace", [str(body.lockoutThreshold)]),
        "lockoutDuration": ("replace", [str(adutil.seconds_to_interval(body.lockoutDurationMinutes * 60)) if body.lockoutDurationMinutes else never]),
        "lockOutObservationWindow": ("replace", [str(adutil.seconds_to_interval(body.lockoutWindowMinutes * 60))]),
    }
    try:
        ad.modify(ad.base, changes)
    except LdapError as e:
        audit(ad, "domain.password_policy", ad.base, False, {"error": e.message})
        raise
    audit(ad, "domain.password_policy", ad.base, True, body.dict())
    return get_policy(ad)


# --------------------------------------------------------------- fine-grained password policies
PSO_CONTAINER = "CN=Password Settings Container,CN=System,"


def _pso(e):
    a = e["attributes"]
    return {
        "dn": e["dn"], "name": adutil.first(e, "name"),
        "precedence": int(adutil.first(e, "msDS-PasswordSettingsPrecedence", 0) or 0),
        "minPwdLength": int(adutil.first(e, "msDS-MinimumPasswordLength", 0) or 0),
        "pwdHistoryLength": int(adutil.first(e, "msDS-PasswordHistoryLength", 0) or 0),
        "complexity": adutil.first(e, "msDS-PasswordComplexityEnabled") == "TRUE",
        "reversibleEncryption": adutil.first(e, "msDS-PasswordReversibleEncryptionEnabled") == "TRUE",
        "maxPwdAgeDays": adutil.interval_to_seconds(adutil.first(e, "msDS-MaximumPasswordAge", 0)) // 86400,
        "minPwdAgeDays": adutil.interval_to_seconds(adutil.first(e, "msDS-MinimumPasswordAge", 0)) // 86400,
        "lockoutThreshold": int(adutil.first(e, "msDS-LockoutThreshold", 0) or 0),
        "lockoutDurationMinutes": adutil.interval_to_seconds(adutil.first(e, "msDS-LockoutDuration", 0)) // 60,
        "lockoutWindowMinutes": adutil.interval_to_seconds(adutil.first(e, "msDS-LockoutObservationWindow", 0)) // 60,
        "appliesTo": a.get("msDS-PSOAppliesTo", []),
        "description": adutil.first(e, "description", ""),
    }


@router.get("/fgpp")
def list_fgpp(ad: AD = Depends(ad_dep)):
    rows = ad.search(PSO_CONTAINER + ad.base, "(objectClass=msDS-PasswordSettings)", scope="one")
    return sorted([_pso(r) for r in rows], key=lambda x: x["precedence"])


class PsoIn(BaseModel):
    dn: str = ""
    name: str
    precedence: int = 10
    minPwdLength: int = 8
    pwdHistoryLength: int = 24
    complexity: bool = True
    reversibleEncryption: bool = False
    maxPwdAgeDays: int = 42
    minPwdAgeDays: int = 1
    lockoutThreshold: int = 0
    lockoutDurationMinutes: int = 30
    lockoutWindowMinutes: int = 30
    appliesTo: list[str] = []
    description: str = ""


@router.post("/fgpp")
def save_fgpp(body: PsoIn, ad: AD = Depends(ad_dep)):
    attrs = {
        "msDS-PasswordSettingsPrecedence": str(body.precedence),
        "msDS-MinimumPasswordLength": str(body.minPwdLength),
        "msDS-PasswordHistoryLength": str(body.pwdHistoryLength),
        "msDS-PasswordComplexityEnabled": "TRUE" if body.complexity else "FALSE",
        "msDS-PasswordReversibleEncryptionEnabled": "TRUE" if body.reversibleEncryption else "FALSE",
        "msDS-MaximumPasswordAge": str(adutil.seconds_to_interval(body.maxPwdAgeDays * 86400)),
        "msDS-MinimumPasswordAge": str(adutil.seconds_to_interval(body.minPwdAgeDays * 86400)),
        "msDS-LockoutThreshold": str(body.lockoutThreshold),
        "msDS-LockoutDuration": str(adutil.seconds_to_interval(body.lockoutDurationMinutes * 60)),
        "msDS-LockoutObservationWindow": str(adutil.seconds_to_interval(body.lockoutWindowMinutes * 60)),
    }
    try:
        if body.dn:
            changes = {k: ("replace", [v]) for k, v in attrs.items()}
            changes["msDS-PSOAppliesTo"] = ("replace", body.appliesTo)
            changes["description"] = ("replace", [body.description] if body.description else [])
            ad.modify(body.dn, changes)
            dn = body.dn
        else:
            dn = f"CN={adutil.escape_rdn(body.name)},{PSO_CONTAINER}{ad.base}"
            attrs["msDS-PSOAppliesTo"] = body.appliesTo
            attrs["description"] = body.description
            ad.add(dn, ["top", "msDS-PasswordSettings"], attrs)
    except LdapError as e:
        audit(ad, "domain.fgpp_save", body.name, False, {"error": e.message})
        raise
    audit(ad, "domain.fgpp_save", dn, True, body.dict())
    return {"dn": dn}


# --------------------------------------------------------------- FSMO transfer
class FsmoIn(BaseModel):
    role: str
    dc_id: int


@router.post("/fsmo/transfer")
def fsmo_transfer(body: FsmoIn, ad: AD = Depends(ad_dep)):
    """Transfer a role by binding to the *target* DC as the signed-in user and
    writing the matching rootDSE operational attribute (same as samba-tool/ntdsutil)."""
    target = dcstore.get_dc(body.dc_id)
    if not target:
        raise HTTPException(404, "Unknown DC")
    s = ad.session
    if s.kind == "ad":
        user, pw = s.upn or s.username, s.password()
    else:
        sa = service_account()
        user, pw = sa["username"], sa["password"]
    tconn = connect(target, user, pw)
    try:
        tad = AD(tconn, target)
        from ldap3 import MODIFY_REPLACE
        if body.role in ("domaindns", "forestdns"):
            holders = fsmo_holders(tad)
            ntds = adutil.first(tad.rootdse(["dsServiceName"]), "dsServiceName")
            tad.modify(holders[body.role]["object"], {"fSMORoleOwner": ("replace", [ntds])})
        else:
            attr = {"rid": "becomeRidMaster", "pdc": "becomePdc", "infrastructure": "becomeInfrastructureMaster",
                    "schema": "becomeSchemaMaster", "naming": "becomeDomainMaster"}.get(body.role)
            if not attr:
                raise HTTPException(400, "Unknown role")
            value = b"1"
            if body.role == "pdc":
                tconn.search(tad.base, "(objectClass=*)", "BASE", attributes=["objectSid"])
                value = tconn.response[0]["raw_attributes"]["objectSid"][0]
            ok = tconn.modify("", {attr: [(MODIFY_REPLACE, [value])]})
            if not ok:
                raise LdapError(f"Transfer failed: {tconn.result.get('description')} {tconn.result.get('message')}")
    except LdapError as e:
        audit(ad, "domain.fsmo_transfer", body.role, False, {"to": target["name"], "error": e.message})
        raise
    finally:
        try:
            tconn.unbind()
        except Exception:
            pass
    audit(ad, "domain.fsmo_transfer", body.role, True, {"to": target["name"]})
    return {"ok": True}


# --------------------------------------------------------------- sites
@router.get("/sites")
def sites(ad: AD = Depends(ad_dep)):
    base = "CN=Sites," + ad.info["config_nc"]
    out = []
    for s in ad.search(base, "(objectClass=site)", attrs=["name", "description", "location", "gPLink"], scope="one"):
        servers = ad.search("CN=Servers," + s["dn"], "(objectClass=server)", attrs=["name", "dNSHostName"],
                            scope="one")
        out.append({"dn": s["dn"], "name": adutil.first(s, "name"), "description": adutil.first(s, "description", ""),
                    "location": adutil.first(s, "location", ""),
                    "servers": [{"name": adutil.first(x, "name"), "host": adutil.first(x, "dNSHostName", "")} for x in servers]})
    subnets = [{"dn": x["dn"], "name": adutil.first(x, "name"), "site": adutil.rdn_value(adutil.first(x, "siteObject", "")),
                "location": adutil.first(x, "location", ""), "description": adutil.first(x, "description", "")}
               for x in ad.search("CN=Subnets," + base, "(objectClass=subnet)",
                                  attrs=["name", "siteObject", "location", "description"], scope="one")]
    links = [{"dn": x["dn"], "name": adutil.first(x, "name"), "cost": adutil.first(x, "cost"),
              "interval": adutil.first(x, "replInterval"),
              "sites": [adutil.rdn_value(s) for s in x["attributes"].get("siteList", [])]}
             for x in ad.search("CN=Inter-Site Transports," + base, "(objectClass=siteLink)",
                                attrs=["name", "cost", "replInterval", "siteList"])]
    return {"sites": out, "subnets": subnets, "links": links}


class SiteIn(BaseModel):
    name: str
    description: str = ""


@router.post("/sites")
def create_site(body: SiteIn, ad: AD = Depends(ad_dep)):
    base = "CN=Sites," + ad.info["config_nc"]
    dn = f"CN={adutil.escape_rdn(body.name)},{base}"
    ad.add(dn, ["top", "site"], {"description": body.description})
    ad.add("CN=NTDS Site Settings," + dn, ["top", "nTDSSiteSettings"], {})
    ad.add("CN=Servers," + dn, ["top", "serversContainer"], {})
    # add to the default site link so replication works out of the box
    try:
        ad.modify("CN=DEFAULTIPSITELINK,CN=IP,CN=Inter-Site Transports," + base, {"siteList": ("add", [dn])})
    except LdapError:
        pass
    audit(ad, "site.create", dn, True)
    return {"dn": dn}


class SubnetIn(BaseModel):
    name: str  # e.g. 10.0.0.0/24
    site: str  # site DN
    location: str = ""
    description: str = ""


@router.post("/subnets")
def create_subnet(body: SubnetIn, ad: AD = Depends(ad_dep)):
    dn = f"CN={adutil.escape_rdn(body.name)},CN=Subnets,CN=Sites,{ad.info['config_nc']}"
    ad.add(dn, ["top", "subnet"], {"siteObject": body.site, "location": body.location, "description": body.description})
    audit(ad, "subnet.create", dn, True)
    return {"dn": dn}


# --------------------------------------------------------------- trusts
TRUST_DIR = {"0": "Disabled", "1": "Inbound", "2": "Outbound", "3": "Bidirectional"}
TRUST_TYPE = {"1": "Downlevel (NT4)", "2": "Uplevel (AD)", "3": "MIT Kerberos", "4": "DCE"}


@router.get("/trusts")
def trusts(ad: AD = Depends(ad_dep)):
    rows = ad.search("CN=System," + ad.base, "(objectClass=trustedDomain)",
                     attrs=["name", "trustPartner", "flatName", "trustDirection", "trustType", "trustAttributes",
                            "whenCreated"], scope="one")
    return [{"dn": r["dn"], "partner": adutil.first(r, "trustPartner"), "flat": adutil.first(r, "flatName"),
             "direction": TRUST_DIR.get(adutil.first(r, "trustDirection", ""), "?"),
             "type": TRUST_TYPE.get(adutil.first(r, "trustType", ""), "?"),
             "transitive": not int(adutil.first(r, "trustAttributes", 0) or 0) & 1,
             "forest": bool(int(adutil.first(r, "trustAttributes", 0) or 0) & 8),
             "created": adutil.gentime_to_iso(adutil.first(r, "whenCreated", ""))} for r in rows]


# --------------------------------------------------------------- recycle bin
@router.get("/deleted")
def deleted(q: str = "", ad: AD = Depends(ad_dep)):
    filt = "(isDeleted=TRUE)"
    if q:
        filt = f"(&(isDeleted=TRUE)(|(name=*{adutil.escape_filter(q)}*)(sAMAccountName={adutil.escape_filter(q)}*)))"
    rows = ad.search("CN=Deleted Objects," + ad.base, filt,
                     attrs=["name", "objectClass", "lastKnownParent", "whenChanged", "sAMAccountName",
                            "msDS-LastKnownRDN", "isRecycled"], scope="one", controls=[CTRL_SHOW_DELETED], limit=5000)
    part = ad.get("CN=Partitions," + ad.info["config_nc"], ["msDS-EnabledFeature"])
    rb = bool(part) and any("Recycle Bin Feature" in f for f in part["attributes"].get("msDS-EnabledFeature", []))
    out = []
    for r in rows:
        classes = r["attributes"].get("objectClass", [])
        recycled = adutil.first(r, "isRecycled") == "TRUE"
        # With the Recycle Bin on, isRecycled means past the deleted-object lifetime
        # (not restorable). Without it, every deleted object is a tombstone: it can
        # be reanimated but most attributes (and group memberships) are gone.
        state = ("recycled" if recycled else "deleted") if rb else "tombstone"
        out.append({"dn": r["dn"], "name": adutil.first(r, "msDS-LastKnownRDN") or adutil.first(r, "name", "").split("\n")[0],
                    "objectClass": classes[-1] if classes else "",
                    "sAMAccountName": adutil.first(r, "sAMAccountName", ""),
                    "lastKnownParent": adutil.first(r, "lastKnownParent", ""),
                    "deleted": adutil.gentime_to_iso(adutil.first(r, "whenChanged", "")),
                    "state": state, "recycled": state == "recycled"})
    return out


class RestoreIn(BaseModel):
    dn: str
    target: str = ""


@router.post("/deleted/restore")
def restore(body: RestoreIn, ad: AD = Depends(ad_dep)):
    e = ad.get(body.dn, ["msDS-LastKnownRDN", "lastKnownParent", "name", "objectClass"], controls=[CTRL_SHOW_DELETED])
    if not e:
        raise HTTPException(404, "Deleted object not found")
    rdn_val = adutil.first(e, "msDS-LastKnownRDN") or adutil.first(e, "name", "").split("\n")[0]
    parent = body.target or adutil.first(e, "lastKnownParent")
    if "\\0ADEL:" in parent or "\nDEL:" in parent or parent.lower().startswith("cn=deleted objects"):
        raise HTTPException(409, "The original location was deleted too. Restore the parent OU first, "
                                 "or choose a different target location.")
    classes = [c.lower() for c in e["attributes"].get("objectClass", [])]
    key = "OU" if "organizationalunit" in classes else "CN"
    new_dn = f"{key}={adutil.escape_rdn(rdn_val)},{parent}"
    from ldap3 import MODIFY_DELETE, MODIFY_REPLACE
    ok = ad.conn.modify(body.dn, {"isDeleted": [(MODIFY_DELETE, [])],
                                   "distinguishedName": [(MODIFY_REPLACE, [new_dn])]},
                        controls=[CTRL_SHOW_DELETED])
    if not ok:
        msg = f"{ad.conn.result.get('description')}: {ad.conn.result.get('message')}"
        audit(ad, "object.restore", body.dn, False, {"error": msg})
        raise LdapError("Restore failed - " + msg)
    audit(ad, "object.restore", new_dn, True, {"from": body.dn})
    return {"dn": new_dn}


@router.post("/recycle-bin/enable")
def enable_recycle_bin(ad: AD = Depends(ad_dep)):
    feature = "CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services," + ad.info["config_nc"]
    from ldap3 import MODIFY_ADD
    ntds = adutil.first(ad.rootdse(["dsServiceName"]), "dsServiceName")
    ok = ad.conn.modify("", {"enableOptionalFeature": [(MODIFY_ADD, [f"CN=Partitions,{ad.info['config_nc']}:766ddcd8-acd0-445e-f3b9-a7f9b6744f2a"])]})
    if not ok:
        raise LdapError(f"Enable failed: {ad.conn.result.get('description')} {ad.conn.result.get('message')}")
    audit(ad, "domain.recycle_bin_enable", feature, True, {"ntds": ntds})
    return {"ok": True}


# --------------------------------------------------------------- DNS (read via LDAP)
def _zone_bases(ad: AD):
    return [
        ("DomainDnsZones", "DC=DomainDnsZones," + ad.base),
        ("ForestDnsZones", "DC=ForestDnsZones," + (ad.info["root_nc"] or ad.base)),
        ("Legacy", "CN=MicrosoftDNS,CN=System," + ad.base),
    ]


@router.get("/dns/zones")
def dns_zones(ad: AD = Depends(ad_dep)):
    out = []
    for part, base in _zone_bases(ad):
        try:
            rows = ad.search(base, "(objectClass=dnsZone)", attrs=["name", "whenCreated", "dNSProperty"], limit=2000)
        except LdapError:
            continue
        for r in rows:
            name = adutil.first(r, "name")
            if name in ("RootDNSServers", "..TrustAnchors"):
                continue
            out.append({"dn": r["dn"], "name": name, "partition": part,
                        "reverse": name.endswith(".arpa")})
    return out


@router.get("/dns/records")
def dns_records(zone_dn: str, ad: AD = Depends(ad_dep)):
    rows = ad.search(zone_dn, "(objectClass=dnsNode)", attrs=["name", "dnsRecord", "dNSTombstoned"], scope="one",
                     limit=50000)
    out = []
    for r in rows:
        if adutil.first(r, "dNSTombstoned") == "TRUE":
            continue
        name = adutil.first(r, "name")
        for v in r["attributes"].get("dnsRecord", []):
            if isinstance(v, dict) and "$binary" in v:
                rec = dnsrecord.decode(base64.b64decode(v["$binary"]))
                if rec["type"] == "ZERO":
                    continue
                rec["name"] = name
                rec["node_dn"] = r["dn"]
                out.append(rec)
    out.sort(key=lambda x: (x["name"] != "@", x["name"].lower(), x["type"]))
    return out
