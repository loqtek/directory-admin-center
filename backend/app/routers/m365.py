"""Microsoft 365: create and manage cloud accounts next to the ones in AD, through Microsoft Graph (see msgraph.py).

An account gets a mailbox when a licence that includes Exchange Online is assigned to it. The AD and Microsoft accounts
stay separate: nothing syncs between them. Where Entra Connect does sync this AD, it creates the cloud accounts itself,
so creating both here is refused (it would make duplicates).
"""
import re
import time
import urllib.parse

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from .. import adutil, crypto, db, msgraph, permissions
from ..ldapconn import LdapError
from ..msgraph import GraphError, call, call_all, cached, config_or_error
from ..sessions import ad_dep, audit, get as get_session

router = APIRouter(prefix="/api/m365", tags=["microsoft 365"])
settings_router = APIRouter(prefix="/api/settings/m365", tags=["microsoft 365"])

GUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
DOMAIN = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$")
ADDRESS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._'-]{0,62}$")
SELECT = ("id,displayName,givenName,surname,userPrincipalName,mail,jobTitle,department,officeLocation,usageLocation,accountEnabled,"
          "assignedLicenses,onPremisesSyncEnabled,createdDateTime,userType")
EDITABLE = ("displayName", "givenName", "surname", "jobTitle", "department", "officeLocation", "usageLocation")

# What each feature needs: any one of these application permissions. The first is the one the setup guide asks for.
_RW = "User.ReadWrite.All"
_DIR = ["Directory.ReadWrite.All"]
FEATURES = [
    ("Find and open accounts", [_RW, "User.Read.All", "Directory.Read.All"] + _DIR, True, ""),
    ("Create accounts", [_RW, "User.Create"] + _DIR, True, ""),
    ("Edit details", [_RW, "User.ReadUpdate.All"] + _DIR, False, ""),
    ("Assign licences", [_RW, "LicenseAssignment.ReadWrite.All"] + _DIR, True, ""),
    ("See licences and directory sync", ["Organization.Read.All", "Organization.ReadWrite.All", "Directory.Read.All"] + _DIR, True, ""),
    ("See email domains", ["Domain.Read.All", "Domain.ReadWrite.All", "Directory.Read.All"] + _DIR, True, ""),
    ("Block and allow sign-in", ["User.EnableDisableAccount.All"], False, ""),
    ("Reset passwords", ["User-PasswordProfile.ReadWrite.All"], False, "Also needs the User Administrator role on the app; that can't be checked from here"),
    ("Sign out everywhere", ["User.RevokeSessions.All"], False, ""),
]

SKU_NAMES = {
    "O365_BUSINESS_ESSENTIALS": "Microsoft 365 Business Basic", "O365_BUSINESS_PREMIUM": "Microsoft 365 Business Standard", "SPB": "Microsoft 365 Business Premium",
    "O365_BUSINESS": "Microsoft 365 Apps for business", "OFFICESUBSCRIPTION": "Microsoft 365 Apps for enterprise", "SPE_E3": "Microsoft 365 E3",
    "SPE_E5": "Microsoft 365 E5", "SPE_F1": "Microsoft 365 F3", "STANDARDPACK": "Office 365 E1", "ENTERPRISEPACK": "Office 365 E3",
    "ENTERPRISEPREMIUM": "Office 365 E5", "DESKLESSPACK": "Office 365 F3", "EXCHANGESTANDARD": "Exchange Online (Plan 1)",
    "EXCHANGEENTERPRISE": "Exchange Online (Plan 2)", "EXCHANGEDESKLESS": "Exchange Online Kiosk", "AAD_PREMIUM": "Entra ID P1", "AAD_PREMIUM_P2": "Entra ID P2",
    "EMS": "Enterprise Mobility + Security E3", "EMSPREMIUM": "Enterprise Mobility + Security E5", "POWER_BI_STANDARD": "Power BI (free)",
    "POWER_BI_PRO": "Power BI Pro", "FLOW_FREE": "Power Automate (free)", "VISIOCLIENT": "Visio Plan 2", "PROJECTPROFESSIONAL": "Project Plan 3",
    "INTUNE_A": "Intune Plan 1",
}


# ------------------------------------------------------------------ tenant
def _licences(cfg, cert=None):
    def load():
        out = []
        for s in call(cfg, "GET", "subscribedSkus", cert=cert, hint="Seeing licences needs Organization.Read.All.")["value"]:
            if s.get("appliesTo") != "User":
                continue
            units = s.get("prepaidUnits") or {}
            total = int(units.get("enabled") or 0) + int(units.get("warning") or 0)
            plans = [str(p.get("servicePlanName") or "") for p in s.get("servicePlans") or []]
            part = s.get("skuPartNumber") or ""
            out.append({"id": s["skuId"], "part": part, "name": SKU_NAMES.get(part, part.replace("_", " ")), "total": total, "used": int(s.get("consumedUnits") or 0),
                        "available": max(0, total - int(s.get("consumedUnits") or 0)), "usable": s.get("capabilityStatus") in ("Enabled", "Warning"),
                        "mailbox": any(p.startswith("EXCHANGE_") and not re.search(r"FOUNDATION|ARCHIVE|ANALYTICS", p) for p in plans)})
        return sorted(out, key=lambda x: (not x["mailbox"], x["name"]))
    return load() if cert else cached(cfg, "skus", load)


def _domains(cfg, cert=None):
    def load():
        rows, _ = call_all(cfg, "domains", cert=cert, hint="Seeing email domains needs Domain.Read.All.")
        return [{"name": d["id"].lower(), "default": bool(d.get("isDefault")), "federated": d.get("authenticationType") == "Federated",
                 "email": "Email" in (d.get("supportedServices") or [])} for d in rows if d.get("isVerified")]
    return load() if cert else cached(cfg, "domains", load)


def _org(cfg, cert=None):
    def load():
        o = (call(cfg, "GET", "organization", params={"$select": "id,displayName,onPremisesSyncEnabled,countryLetterCode"}, cert=cert,
                  hint="Reading the organization needs Organization.Read.All.")["value"] or [{}])[0]
        return {"name": o.get("displayName") or "", "synced": bool(o.get("onPremisesSyncEnabled")), "country": o.get("countryLetterCode") or ""}
    return load() if cert else cached(cfg, "org", load)


def _need(request: Request):
    s = get_session(request)
    permissions.require(s, "m365.manage")
    return s, config_or_error()


@router.get("/options")
def options(request: Request):
    """What the forms need: domains, licences, and whether this tenant is synced from an on-premises AD."""
    _, cfg = _need(request)
    org = _org(cfg)
    return {"org": org["name"], "synced": org["synced"], "usage_location": cfg["usage_location"] or org["country"], "domains": _domains(cfg), "licences": _licences(cfg)}


# ------------------------------------------------------------------ accounts
def _view(u: dict, names: dict) -> dict:
    return {**{k: u.get(k) or "" for k in ("id", "displayName", "givenName", "surname", "userPrincipalName", "mail", "jobTitle", "department", "officeLocation",
                                           "usageLocation", "createdDateTime")},
            "enabled": bool(u.get("accountEnabled")), "synced": bool(u.get("onPremisesSyncEnabled")), "guest": u.get("userType") == "Guest",
            "licences": [{"id": x["skuId"], "name": names.get(x["skuId"], x["skuId"])} for x in u.get("assignedLicenses") or []]}


def _names(cfg) -> dict:
    try:
        return {x["id"]: x["name"] for x in _licences(cfg)}
    except GraphError:
        return {}


def _q(v: str) -> str:
    return "'" + v.replace("'", "''") + "'"


def _id(v: str) -> str:
    if not GUID.match(v or ""):
        raise HTTPException(400, "Bad account ID")
    return v


@router.get("/users")
def users(request: Request, q: str = "", match: str = ""):
    """q: names or addresses starting with this. match: comma-separated addresses, for the account(s) of one AD user."""
    _, cfg = _need(request)
    params = {"$select": SELECT, "$top": "100"}
    if match:
        wanted = [x.strip() for x in match.split(",") if "@" in x][:4]
        if not wanted:
            return {"users": [], "more": False}
        params["$filter"] = " or ".join(f"userPrincipalName eq {_q(x)} or mail eq {_q(x)}" for x in wanted)
    elif q.strip():
        v = _q(q.strip()[:100])
        params["$filter"] = " or ".join(f"startswith({a},{v})" for a in ("displayName", "surname", "userPrincipalName", "mail"))
    rows, more = call_all(cfg, "users", params, limit=500, hint="Finding accounts needs User.ReadWrite.All.")
    names = _names(cfg)
    return {"users": sorted((_view(u, names) for u in rows), key=lambda u: u["displayName"].lower()), "more": more}


def _get(cfg, uid: str) -> dict:
    return call(cfg, "GET", "users/" + _id(uid), params={"$select": SELECT})


@router.get("/users/{uid}")
def user(uid: str, request: Request):
    _, cfg = _need(request)
    return _view(_get(cfg, uid), _names(cfg))


class MsAccount(BaseModel):
    """The Microsoft side of a new user."""
    address: str                  # sign-in name and email address
    displayName: str = ""
    givenName: str = ""
    surname: str = ""
    jobTitle: str = ""
    department: str = ""
    usageLocation: str = ""
    licences: list[str] = []
    password: str = ""            # empty: make one up
    must_change: bool = True
    enabled: bool = True


def preflight(cfg, a: MsAccount, with_ad: bool) -> list:
    """Everything that can be known before creating anything. Raises GraphError, or returns warnings."""
    a.address = a.address.strip()
    local, _, domain = a.address.partition("@")
    if not ADDRESS.match(local) or local.endswith(".") or ".." in local:
        raise GraphError(f"“{a.address}” isn't a usable email address (letters, digits and . _ - before the @)", 400)
    if with_ad and _org(cfg)["synced"]:
        raise GraphError("This Microsoft tenant is synced from an on-premises AD (Entra Connect). Create the user in AD only: the sync adds the Microsoft account, "
                         "and you can then assign its licence under Microsoft 365.", 409)
    d = next((x for x in _domains(cfg) if x["name"] == domain.lower()), None)
    if not d:
        raise GraphError(f"“{domain}” isn't a verified domain of this Microsoft tenant", 400)
    if d["federated"]:
        raise GraphError(f"People @{domain} sign in through another identity provider, so accounts there have to be created by that provider", 409)
    a.usageLocation = (a.usageLocation or cfg["usage_location"] or _org(cfg)["country"]).strip().upper()
    if a.licences and not re.match(r"^[A-Z]{2}$", a.usageLocation):
        raise GraphError("Microsoft needs the person's country before it assigns a licence. Choose a usage location.", 400)
    warnings, skus = [], {x["id"]: x for x in _licences(cfg)} if a.licences else {}
    for i in a.licences:
        sku = skus.get(i)
        if not sku:
            raise GraphError("One of the licences doesn't exist any more. Reload and choose again.", 400)
        if not sku["usable"] or sku["available"] < 1:
            raise GraphError(f"No {sku['name']} licences left ({sku['used']} of {sku['total']} used). Buy more in the Microsoft 365 admin center, or choose another.", 409)
    if not any(skus[i]["mailbox"] for i in a.licences):
        warnings.append("No mailbox: none of the chosen licences includes Exchange Online")
    elif not d["email"]:
        warnings.append(f"@{d['name']} isn't set up for email in Microsoft 365 yet, so mail to it may not arrive")
    try:
        call(cfg, "GET", "users/" + urllib.parse.quote(a.address, safe="@"), params={"$select": "id"})
    except GraphError as e:
        if e.status_code != 404:
            raise
        if not call(cfg, "GET", "users", params={"$select": "id", "$filter": f"mail eq {_q(a.address)}"}).get("value"):
            return warnings
    raise GraphError(f"{a.address} already exists in Microsoft 365", 409)


def create_account(cfg, a: MsAccount) -> dict:
    """Create the account (after preflight) and assign its licences. Licence problems are warnings: the account exists by then."""
    generated = None if a.password else crypto.generate_password()
    body = {"accountEnabled": a.enabled, "displayName": a.displayName or a.address.split("@")[0], "mailNickname": a.address.split("@")[0], "userPrincipalName": a.address,
            "passwordProfile": {"password": a.password or generated, "forceChangePasswordNextSignIn": a.must_change}}
    for k in ("givenName", "surname", "jobTitle", "department", "usageLocation"):
        if getattr(a, k):
            body[k] = getattr(a, k)
    u = call(cfg, "POST", "users", body, hint="Creating accounts needs User.ReadWrite.All.")
    out = {"ok": True, "id": u["id"], "address": a.address, "password": generated, "licences": [], "warnings": []}
    if a.licences:
        for attempt in range(5):  # a new account takes a moment to reach all of Microsoft's servers
            try:
                call(cfg, "POST", f"users/{u['id']}/assignLicense", {"addLicenses": [{"skuId": i, "disabledPlans": []} for i in a.licences], "removeLicenses": []},
                     hint="Assigning licences needs User.ReadWrite.All.")
                names = _names(cfg)
                out["licences"] = [names.get(i, i) for i in a.licences]
                break
            except GraphError as e:
                if e.status_code == 404 and attempt < 4:
                    time.sleep(2)
                    continue
                out["warnings"].append(f"The account exists, but its licence wasn't assigned: {e.message}")
                break
        msgraph.drop_cache("skus")
    return out


def create_for_ad(s, a: MsAccount, dn: str, warnings: list) -> dict:
    """The Microsoft half of 'create both', once the AD user exists. Never raises: the AD user stays either way."""
    try:
        out = create_account(config_or_error(), a)
        out["warnings"] = warnings + out["warnings"]
        audit(s, "m365.user_create", a.address, True, {"ad_user": dn, "id": out["id"], "licences": out["licences"], "warnings": out["warnings"]})
        return out
    except GraphError as e:
        audit(s, "m365.user_create", a.address, False, {"ad_user": dn, "error": e.message})
        return {"ok": False, "address": a.address, "error": e.message, "warnings": [], "licences": [], "password": None}


class CreateIn(MsAccount):
    dn: str = ""     # an AD user this account belongs to: their email attribute is filled in if it's empty


@router.post("/users")
def create(b: CreateIn, request: Request):
    s, cfg = _need(request)
    try:
        warnings = preflight(cfg, b, with_ad=bool(b.dn))
        out = create_account(cfg, b)
    except GraphError as e:
        audit(s, "m365.user_create", b.address, False, {"error": e.message})
        raise
    out["warnings"] = warnings + out["warnings"]
    if b.dn and permissions.has(s, "users.manage"):
        gen = ad_dep(request)
        try:
            ad = next(gen)
            e = ad.get(b.dn, ["mail"])
            if e and not adutil.first(e, "mail"):
                ad.modify(b.dn, {"mail": ("replace", [b.address])})
        except LdapError as e:
            out["warnings"].append(f"The email address wasn't added to the AD user: {e.message}")
        finally:
            gen.close()
    audit(s, "m365.user_create", b.address, True, {"ad_user": b.dn, "id": out["id"], "licences": out["licences"], "warnings": out["warnings"]})
    return out


def _change(request: Request, uid: str, action: str, fn, details=None, synced_ok=False):
    """Run one change on an account and audit it."""
    s, cfg = _need(request)
    u = _get(cfg, uid)
    name = u.get("userPrincipalName") or uid
    try:
        if u.get("onPremisesSyncEnabled") and not synced_ok:
            raise GraphError("This account is synced from an on-premises AD. Change it there; the sync copies it to Microsoft.", 409)
        fn(cfg, u)
    except GraphError as e:
        audit(s, action, name, False, {**(details or {}), "error": e.message})
        raise
    audit(s, action, name, True, details)


class EditIn(BaseModel):
    displayName: str | None = None
    givenName: str | None = None
    surname: str | None = None
    jobTitle: str | None = None
    department: str | None = None
    officeLocation: str | None = None
    usageLocation: str | None = None


@router.patch("/users/{uid}")
def edit(uid: str, b: EditIn, request: Request):
    body = {k: (getattr(b, k).strip() or None) for k in EDITABLE if getattr(b, k) is not None}
    if not body:
        return {"ok": True}
    if "displayName" in body and not body["displayName"]:
        raise HTTPException(400, "The display name can't be empty")
    if "usageLocation" in body:
        body["usageLocation"] = (body["usageLocation"] or "").upper()
        if not re.match(r"^[A-Z]{2}$", body["usageLocation"]):
            raise HTTPException(400, "The usage location is a two-letter country code, for example US")
    _change(request, uid, "m365.user_edit", lambda cfg, u: call(cfg, "PATCH", "users/" + uid, body, hint="Editing accounts needs User.ReadWrite.All."),
            {"changes": body}, synced_ok=set(body) == {"usageLocation"})
    return {"ok": True}


class LicencesIn(BaseModel):
    add: list[str] = []
    remove: list[str] = []


@router.post("/users/{uid}/licences")
def licences(uid: str, b: LicencesIn, request: Request):
    for i in b.add + b.remove:
        _id(i)

    def go(cfg, u):
        if b.add and not u.get("usageLocation"):
            raise GraphError("Set the usage location first: Microsoft needs the person's country before it assigns a licence.", 409)
        call(cfg, "POST", f"users/{uid}/assignLicense", {"addLicenses": [{"skuId": i, "disabledPlans": []} for i in b.add], "removeLicenses": b.remove},
             hint="Assigning licences needs User.ReadWrite.All.")
        msgraph.drop_cache("skus")
    names = _names(config_or_error())
    _change(request, uid, "m365.licences", go, {"added": [names.get(i, i) for i in b.add], "removed": [names.get(i, i) for i in b.remove]}, synced_ok=True)
    return {"ok": True}


class BlockIn(BaseModel):
    blocked: bool


def _sign_out(cfg, uid):
    call(cfg, "POST", f"users/{uid}/revokeSignInSessions", hint="Signing people out needs User.RevokeSessions.All.")


@router.post("/users/{uid}/block")
def block(uid: str, b: BlockIn, request: Request):
    """Block or allow sign-in. Blocking also ends the sessions they have open, where the app may do that."""
    warnings = []

    def go(cfg, u):
        call(cfg, "PATCH", "users/" + uid, {"accountEnabled": not b.blocked}, hint="Blocking sign-in needs User.EnableDisableAccount.All; administrators can't be blocked from here.")
        if b.blocked:
            try:
                _sign_out(cfg, uid)
            except GraphError as e:
                warnings.append(f"Blocked, but apps that are already open may keep working for about an hour: {e.message}")
    _change(request, uid, "m365.block" if b.blocked else "m365.unblock", go)
    return {"ok": True, "warnings": warnings}


@router.post("/users/{uid}/sign-out")
def sign_out(uid: str, request: Request):
    _change(request, uid, "m365.sign_out", lambda cfg, u: _sign_out(cfg, uid), synced_ok=True)
    return {"ok": True}


PW_HINT = "Resetting passwords needs User-PasswordProfile.ReadWrite.All and the User Administrator role on the app; administrators' passwords can't be reset from here."


class PasswordIn(BaseModel):
    password: str = ""
    must_change: bool = True


@router.post("/users/{uid}/password")
def password(uid: str, b: PasswordIn, request: Request):
    pw = b.password or crypto.generate_password()
    _change(request, uid, "m365.password", lambda cfg, u: call(
        cfg, "PATCH", "users/" + uid, {"passwordProfile": {"password": pw, "forceChangePasswordNextSignIn": b.must_change}},
        hint=PW_HINT),
        {"must_change": b.must_change})
    return {"ok": True, "password": None if b.password else pw}


# ------------------------------------------------------------------ provider (see linked.py)
LABEL, PERM, enabled = "Microsoft 365", "m365.manage", msgraph.enabled


def find(addresses: list) -> list:
    cfg = config_or_error()
    flt = " or ".join(f"userPrincipalName eq {_q(x)} or mail eq {_q(x)}" for x in addresses[:4])
    rows, _ = call_all(cfg, "users", {"$select": SELECT, "$top": "100", "$filter": flt}, limit=10)
    return [{"id": u["id"], "address": u.get("userPrincipalName") or "", "displayName": u.get("displayName") or "", "enabled": bool(u.get("accountEnabled")),
             "password": "It's synced from AD, so resetting the AD password is enough" if u.get("onPremisesSyncEnabled") else True} for u in rows]


def set_password(uid: str, pw: str, must_change: bool):
    call(config_or_error(), "PATCH", "users/" + _id(uid), {"passwordProfile": {"password": pw, "forceChangePasswordNextSignIn": must_change}}, hint=PW_HINT)


def set_blocked(uid: str, blocked: bool):
    cfg = config_or_error()
    call(cfg, "PATCH", "users/" + _id(uid), {"accountEnabled": not blocked}, hint="Blocking sign-in needs User.EnableDisableAccount.All; administrators can't be blocked from here.")
    if blocked:
        try:
            _sign_out(cfg, uid)
        except GraphError:
            pass  # open apps keep working for up to an hour; the account itself is blocked


# ------------------------------------------------------------------ connection settings
def _admin(request: Request):
    s = get_session(request)
    permissions.require(s, "settings.manage")
    return s


def _cert_view(c):
    return {k: c[k] for k in ("sha1", "not_after")} if c else None


@settings_router.get("")
def get_settings(request: Request):
    _admin(request)
    cfg = msgraph.get_config()
    return {**{k: cfg[k] for k in ("enabled", "cloud", "tenant", "client_id", "auth", "usage_location")}, "has_secret": bool(cfg["secret"]),
            "cert": _cert_view(cfg["cert"]), "next_cert": _cert_view(cfg["next_cert"]), "clouds": [{"id": k, "label": v["label"]} for k, v in msgraph.CLOUDS.items()],
            "features": [{"label": n, "permission": p[0], "required": r, "note": x} for n, p, r, x in FEATURES]}


class SettingsIn(BaseModel):
    cloud: str = "global"
    tenant: str = ""
    client_id: str = ""
    auth: str = "cert"
    secret: str = ""
    usage_location: str = ""


def _save(cfg):
    db.set_setting("m365", {k: cfg[k] for k in msgraph.DEFAULTS})
    msgraph.forget()


@settings_router.put("")
def save_settings(b: SettingsIn, request: Request):
    s = _admin(request)
    cfg = msgraph.get_config()
    tenant, client = b.tenant.strip(), b.client_id.strip()
    if b.cloud not in msgraph.CLOUDS or b.auth not in ("cert", "secret"):
        raise HTTPException(400, "Unknown cloud or sign-in method")
    if tenant and not GUID.match(tenant) and not DOMAIN.match(tenant):
        raise HTTPException(400, "The tenant is its ID, or a domain such as contoso.onmicrosoft.com")
    if client and not GUID.match(client):
        raise HTTPException(400, "The client ID looks like 00000000-0000-0000-0000-000000000000")
    loc = b.usage_location.strip().upper()
    if loc and not re.match(r"^[A-Z]{2}$", loc):
        raise HTTPException(400, "The usage location is a two-letter country code, for example US")
    if (cfg["cloud"], cfg["tenant"], cfg["client_id"], cfg["auth"]) != (b.cloud, tenant, client, b.auth) or b.secret:
        cfg["enabled"] = False  # a different app: connect again
    cfg.update(cloud=b.cloud, tenant=tenant, client_id=client, auth=b.auth, usage_location=loc)
    if b.secret:
        cfg["secret"] = crypto.encrypt(b.secret.strip())
    _save(cfg)
    audit(s, "m365.settings", client, True, {"tenant": tenant, "cloud": b.cloud, "auth": b.auth, "secret_changed": bool(b.secret)})
    return get_settings(request)


@settings_router.post("/certificate")
def make_certificate(request: Request):
    """A new sign-in certificate. While connected, the current one stays in use until Microsoft accepts the new one."""
    s = _admin(request)
    cfg = msgraph.get_config()
    new = msgraph.new_certificate()
    cfg["next_cert" if cfg["enabled"] and cfg["cert"] else "cert"] = new
    if not cfg["enabled"]:
        cfg["next_cert"] = None
    _save(cfg)
    audit(s, "m365.certificate", new["sha1"], True, {"not_after": new["not_after"]})
    return get_settings(request)


@settings_router.get("/certificate")
def certificate(request: Request):
    _admin(request)
    cfg = msgraph.get_config()
    c = cfg["next_cert"] or cfg["cert"]
    if not c:
        raise HTTPException(404, "There is no certificate yet")
    return {"filename": "directory-admin-center.cer", "pem": c["cert"]}


@settings_router.post("/connect")
def connect(request: Request):
    """Sign in, see what the app may do, and switch the section on if that's enough."""
    s = _admin(request)
    msgraph.forget()
    cfg = msgraph.get_config()
    cert, note = None, ""
    try:
        if cfg["auth"] == "cert" and cfg["next_cert"]:
            try:
                _, roles = msgraph.sign_in(cfg, cfg["next_cert"], fresh=True)
                cfg["cert"], cfg["next_cert"], note = cfg["next_cert"], None, "The new certificate is now in use. You can delete the old one in Entra."
            except GraphError as e:
                if not cfg["cert"]:
                    raise
                note = f"Still using the old certificate, because the new one doesn't work yet: {e.message}"
                _, roles = msgraph.sign_in(cfg, fresh=True)
        else:
            _, roles = msgraph.sign_in(cfg, fresh=True)
        features = [{"label": n, "permission": p[0], "required": r, "note": x, "ok": None if roles is None else any(y in roles for y in p)} for n, p, r, x in FEATURES]
        missing = [f["permission"] for f in features if f["required"] and f["ok"] is False]
        cert = cfg["cert"] if cfg["auth"] == "cert" else None
        org, problem = {"name": "", "synced": False}, ""
        if missing:
            problem = "The app signed in, but it still needs: " + ", ".join(dict.fromkeys(missing)) + ". Add them as application permissions and grant admin consent. New permissions can take a few minutes to arrive."
        else:
            org = _org(cfg, cert)
            _domains(cfg, cert)
            _licences(cfg, cert)
    except GraphError as e:
        audit(s, "m365.connect", cfg["client_id"], False, {"error": e.message})
        raise
    cfg["enabled"] = not problem
    _save(cfg)
    audit(s, "m365.connect", cfg["client_id"], not problem, {"tenant": cfg["tenant"], "org": org["name"], "permissions": roles, "missing": missing})
    return {"connected": not problem, "problem": problem, "org": org["name"], "synced": org["synced"], "features": features, "note": note,
            "extra": [r for r in roles or [] if not any(r in p for _, p, _, _ in FEATURES)]}


@settings_router.post("/disconnect")
def disconnect(request: Request):
    """Switch the section off and forget the credentials."""
    s = _admin(request)
    cfg = msgraph.get_config()
    _save({**cfg, "enabled": False, "secret": "", "cert": None, "next_cert": None})
    audit(s, "m365.disconnect", cfg["client_id"], True)
    return get_settings(request)
