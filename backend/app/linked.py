"""The accounts someone has next to their AD account: Google, Microsoft 365, and a mail server (Stalwart).

Each provider is optional and off until it's connected. This is the one place that knows all of them, so creating a
user, resetting a password and offboarding can treat them alike. A provider module offers:
    LABEL, PERM, enabled(), find(addresses), set_password(id, password, must_change), set_blocked(id, blocked),
    and, for the ones created through MailAccount: preflight(account, with_ad), create_account(account)
"""
from pydantic import BaseModel

from . import adutil, permissions
from .ldapconn import AD
from .msgraph import GraphError
from .sessions import audit


class MailAccount(BaseModel):
    """The other half of a new user, at Google or on the mail server."""
    address: str                 # sign-in name and email address
    displayName: str = ""
    givenName: str = ""
    surname: str = ""
    jobTitle: str = ""
    department: str = ""
    org_unit: str = ""           # Google: where it goes in the organization
    password: str = ""           # empty: make one up
    must_change: bool = True
    enabled: bool = True


def providers() -> dict:
    from .routers import google, m365, stalwart  # they import this module's MailAccount
    return {"google": google, "microsoft": m365, "stalwart": stalwart}


def available(session) -> dict:
    """The connected providers this person may manage."""
    return {k: p for k, p in providers().items() if p.enabled() and permissions.has(session, p.PERM)}


# ------------------------------------------------------------------ creating them together with an AD user
def prepare(ad: AD, u, accounts: dict, mail_set=False) -> dict:
    """Check every requested account before AD is touched, and fill it in from the AD user. Returns warnings per provider.
    The address goes into the AD user's email attribute (mail_set: Microsoft's is already there)."""
    warnings = {}
    for key, a in accounts.items():
        p = providers().get(key)
        if not p or key == "microsoft":
            raise GraphError("Unknown kind of account", 400)
        permissions.require(ad.session, p.PERM)
        if not p.enabled():
            raise GraphError(f"{p.LABEL} isn't connected. Set it up in Settings.", 409)
        a.displayName = a.displayName or u.displayName or " ".join(x for x in (u.givenName, u.sn) if x) or u.sAMAccountName
        a.givenName, a.surname = u.givenName, u.sn
        a.jobTitle, a.department = str(u.attributes.get("title") or ""), str(u.attributes.get("department") or "")
        a.must_change, a.enabled = u.must_change, u.enabled
        warnings[key] = p.preflight(a, with_ad=True)
        if key == "stalwart" and p.linked():
            if mail_set and u.attributes["mail"].lower() != a.address:
                raise GraphError(f"The mail server finds people by their email address in AD, so use the same address everywhere ({u.attributes['mail']} or {a.address})", 400)
            p.in_use(ad, a.address)
        if not mail_set:
            u.attributes, mail_set = {**u.attributes, "mail": a.address}, True
    return warnings


def create(ad: AD, accounts: dict, dn: str, password: str, warnings: dict) -> dict:
    """Once the AD user exists. Never raises: the AD user stays either way."""
    out = {}
    for key, a in accounts.items():
        p = providers()[key]
        a.password = password or a.password
        try:
            r = p.create_account(a)
            r["warnings"] = warnings.get(key, []) + r["warnings"]
            audit(ad, f"{key}.user_create", a.address, True, {"ad_user": dn, "id": r["id"], "warnings": r["warnings"]})
        except GraphError as e:
            audit(ad, f"{key}.user_create", a.address, False, {"ad_user": dn, "error": e.message})
            r = {"ok": False, "address": a.address, "error": e.message, "warnings": [], "password": None}
        out[key] = r
    return out


# ------------------------------------------------------------------ the ones an AD user has
def addresses(entry) -> list:
    out = []
    for v in (adutil.first(entry, "mail"), adutil.first(entry, "userPrincipalName")):
        if v and "@" in str(v) and str(v).lower() not in out:
            out.append(str(v).lower())
    return out


def of_user(ad: AD, dn: str, who=None) -> list:
    """[{provider, label, id, address, enabled, password}] plus {provider, label, error} for one that couldn't be asked.
    password: whether its password can be set here, or why not."""
    if who is None:
        e = ad.get(dn, ["mail", "userPrincipalName"])
        who = addresses(e) if e else []
    out = []
    for key, p in available(ad.session).items():
        try:
            for x in p.find(who) if who else []:
                out.append({"provider": key, "label": p.LABEL, **x})
        except GraphError as err:
            out.append({"provider": key, "label": p.LABEL, "error": err.message})
    return out


def _mine(ad: AD, dn: str, provider: str, account_id: str):
    """The provider, after checking that this account really belongs to that AD user."""
    p = available(ad.session).get(provider)
    if not p:
        raise GraphError("That service isn't connected, or your role doesn't allow it", 403)
    e = ad.get(dn, ["mail", "userPrincipalName"])
    hit = next((x for x in p.find(addresses(e) if e else []) if x["id"] == account_id), None)
    if not hit:
        raise GraphError(f"This {p.LABEL} account doesn't belong to that user any more", 409)
    return p, hit


def set_password(ad: AD, dn: str, provider: str, account_id: str, password: str, must_change: bool) -> dict:
    """Never raises: one result per account, so a problem with one is visible next to the others that worked."""
    label, address = provider, ""
    try:
        p, hit = _mine(ad, dn, provider, account_id)
        label, address = p.LABEL, hit["address"]
        if hit["password"] is not True:
            raise GraphError(hit["password"], 409)
        p.set_password(account_id, password, must_change)
        audit(ad, f"{provider}.password", address, True, {"ad_user": dn, "must_change": must_change})
        return {"provider": provider, "label": label, "address": address, "ok": True}
    except GraphError as e:
        audit(ad, f"{provider}.password", address or account_id, False, {"ad_user": dn, "error": e.message})
        return {"provider": provider, "label": label, "address": address, "ok": False, "error": e.message}


def block_all(ad: AD, dn: str, who: list) -> list:
    """Block sign-in to every account with one of these addresses (offboarding). Returns their names; raises if one failed."""
    done, failed = [], []
    for k, p in providers().items():
        if p.enabled() and not permissions.has(ad.session, p.PERM):
            failed.append(f"{p.LABEL}: your role doesn't allow changing accounts there")
    for a in of_user(ad, dn, who):
        name = f"{a['label']} {a.get('address', '')}".strip()
        try:
            if a.get("error"):
                raise GraphError(a["error"])
            providers()[a["provider"]].set_blocked(a["id"], True)
            audit(ad, f"{a['provider']}.block", a["address"], True, {"ad_user": dn})
            done.append(name)
        except GraphError as e:
            audit(ad, f"{a['provider']}.block", a.get("address", ""), False, {"ad_user": dn, "error": e.message})
            failed.append(f"{name}: {e.message}")
    if failed:
        raise GraphError("; ".join(failed))
    return done
