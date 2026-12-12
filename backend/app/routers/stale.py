"""Macro: find and clean up stale user and computer accounts.

/scan lists accounts with no sign-in for N days (read-only). Last activity is the newest of
lastLogonTimestamp (replicated, but only updated every ~9-14 days), lastLogon on the DC the console uses
and, for computers, pwdLastSet (a running domain member changes its password every 30 days).
Accounts that never signed in count once they are older than N days.

/apply disables, moves (optionally disabling too) or deletes the chosen accounts. It re-reads every
account first and skips any that signed in since the scan, and it never touches DCs, built-in critical
accounts (Administrator, Guest, krbtgt...), or the account the console is acting as.
"""
import datetime as dt

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import adutil, permissions
from ..ldapconn import AD, LdapError
from ..sessions import ad_dep, audit, service_account

router = APIRouter(prefix="/api/macros/stale", tags=["macros-stale"])

DAY = 864_000_000_000  # 100 ns ticks per day
NOT_DC = ("(!(userAccountControl:1.2.840.113556.1.4.803:=8192))"
          "(!(userAccountControl:1.2.840.113556.1.4.803:=67108864))")
KIND_FILTER = {
    "user": "(&(objectCategory=person)(objectClass=user)(!(isCriticalSystemObject=TRUE)))",
    "computer": f"(&(objectCategory=computer)(!(isCriticalSystemObject=TRUE)){NOT_DC})",
}
ATTRS = ["sAMAccountName", "userPrincipalName", "displayName", "name", "objectClass", "userAccountControl",
         "lastLogonTimestamp", "lastLogon", "pwdLastSet", "whenCreated", "operatingSystem", "description",
         "adminCount", "servicePrincipalName", "objectSid", "isCriticalSystemObject"]
MAX_ROWS = 10000


class ScanIn(BaseModel):
    kinds: list[str] = ["user", "computer"]
    days: int = 90
    base: str = ""                  # OU to search (default: the whole domain)
    include_disabled: bool = False
    include_never: bool = True      # never signed in, created more than N days ago
    skip_admins: bool = True        # adminCount=1 (members of protected groups, now or before)
    skip_service: bool = True       # user accounts with a servicePrincipalName (service accounts)
    exclude_groups: list[str] = []  # members (also nested) of these groups are left alone


def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _kind(e) -> str:
    return "computer" if "computer" in [c.lower() for c in e["attributes"].get("objectClass", [])] else "user"


def _activity(e) -> int:
    vals = [_int(adutil.first(e, "lastLogonTimestamp")), _int(adutil.first(e, "lastLogon"))]
    if _kind(e) == "computer":
        vals.append(_int(adutil.first(e, "pwdLastSet")))
    return max([v for v in vals if 0 < v < 0x7FFFFFFFFFFFFFFF] or [0])


def _last_logon(e) -> int:
    return max(_int(adutil.first(e, "lastLogonTimestamp")), _int(adutil.first(e, "lastLogon")))


def _created_ft(e) -> int:
    iso = adutil.gentime_to_iso(adutil.first(e, "whenCreated", ""))
    return adutil.iso_to_filetime(iso) if iso else 0


def _protected_reason(ad: AD, e):
    """Accounts the macro never changes, whatever the user picked."""
    uac = _int(adutil.first(e, "userAccountControl"))
    sid = adutil.first(e, "objectSid", "") or ""
    sam = (adutil.first(e, "sAMAccountName", "") or "").lower()
    if str(adutil.first(e, "isCriticalSystemObject", "")).upper() == "TRUE":
        return "built-in critical account"
    if uac & (0x2000 | 0x4000000):
        return "domain controller"
    if sid.rsplit("-", 1)[-1] in ("500", "501", "502") or sam == "krbtgt":
        return "built-in account"
    if ad.session.dn and e["dn"].lower() == ad.session.dn.lower():
        return "your own account"
    try:
        sa = (service_account() or {}).get("username", "") or ""
    except Exception:  # noqa: BLE001 - no service account configured
        sa = ""
    sa = sa.split("\\")[-1].lower()
    if sa and (sam == sa.split("@")[0] or (adutil.first(e, "userPrincipalName", "") or "").lower() == sa):
        return "the console's service account"
    return None


def _row(e, cutoff):
    act = _activity(e)
    uac = _int(adutil.first(e, "userAccountControl"))
    return {
        "dn": e["dn"], "kind": _kind(e),
        "name": adutil.first(e, "displayName") or adutil.first(e, "name") or adutil.rdn_value(e["dn"]),
        "account": adutil.first(e, "userPrincipalName") or adutil.first(e, "sAMAccountName") or "",
        "enabled": not uac & 2,
        "last_activity": adutil.filetime_to_iso(act) if act else None,
        "last_logon": (adutil.filetime_to_iso(_last_logon(e)) if _last_logon(e) else None),
        "pwd_last_set": (adutil.filetime_to_iso(_int(adutil.first(e, "pwdLastSet"))) if _int(adutil.first(e, "pwdLastSet")) else None),
        "created": adutil.gentime_to_iso(adutil.first(e, "whenCreated", "")),
        "days_inactive": (adutil.now_filetime() - (act or _created_ft(e))) // DAY,
        "never": not _last_logon(e),
        "os": adutil.first(e, "operatingSystem", "") or "",
        "description": adutil.first(e, "description", "") or "",
        "location": adutil.parent_dn(e["dn"]),
    }


@router.post("/scan")
def scan(b: ScanIn, ad: AD = Depends(ad_dep)):
    if b.days < 14:
        raise HTTPException(400, "Use at least 14 days: lastLogonTimestamp is only updated every 9-14 days, so a shorter window lists active accounts")
    kinds = [k for k in b.kinds if k in KIND_FILTER]
    if not kinds:
        raise HTTPException(400, "Choose users, computers or both")
    now = adutil.now_filetime()
    cutoff = now - b.days * DAY
    created_before = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=b.days)).strftime("%Y%m%d%H%M%S.0Z")
    base = b.base or ad.base
    excluded_dns = set()
    for g in b.exclude_groups:
        for e in ad.search(ad.base, f"(memberOf:1.2.840.113556.1.4.1941:={adutil.escape_filter(g)})", attrs=["1.1"], limit=50000):
            excluded_dns.add(e["dn"].lower())
    rows, skipped = [], {"admins": 0, "service": 0, "groups": 0, "protected": 0, "recent_password": 0}
    for k in kinds:
        flt = (f"(&{KIND_FILTER[k]}(whenCreated<={created_before})"
               f"(|(!(lastLogonTimestamp=*))(lastLogonTimestamp<={cutoff}))"
               + ("" if b.include_disabled else "(!(userAccountControl:1.2.840.113556.1.4.803:=2))") + ")")
        try:
            found = ad.search(base, flt, attrs=ATTRS, limit=MAX_ROWS + 1)
        except LdapError as e:
            raise HTTPException(400, f"Search failed: {e.message}")
        for e in found:
            act = _activity(e)
            if act and act > cutoff:
                if k == "computer" and _int(adutil.first(e, "pwdLastSet")) > cutoff:
                    skipped["recent_password"] += 1
                continue  # lastLogon on this DC (or the machine password) is newer than the cutoff
            if not _last_logon(e) and not b.include_never:
                continue
            if _protected_reason(ad, e):
                skipped["protected"] += 1
                continue
            if b.skip_admins and _int(adutil.first(e, "adminCount")) == 1:
                skipped["admins"] += 1
                continue
            if b.skip_service and k == "user" and e["attributes"].get("servicePrincipalName"):
                skipped["service"] += 1
                continue
            if e["dn"].lower() in excluded_dns:
                skipped["groups"] += 1
                continue
            rows.append(_row(e, cutoff))
    rows.sort(key=lambda r: (r["kind"], -r["days_inactive"]))
    return {"rows": rows[:MAX_ROWS], "truncated": len(rows) > MAX_ROWS, "skipped": skipped, "days": b.days,
            "cutoff": adutil.filetime_to_iso(cutoff), "dc": ad.dc.get("host")}


class ApplyIn(BaseModel):
    dns: list[str]
    action: str = "disable"   # disable | move | delete
    disable_too: bool = True  # move: also disable
    target_ou: str = ""
    note: bool = True         # disable: note it in the description
    days: int = 90            # the scan's window, re-checked here


@router.post("/apply")
def apply(b: ApplyIn, ad: AD = Depends(ad_dep)):
    if b.action not in ("disable", "move", "delete"):
        raise HTTPException(400, "action must be disable, move or delete")
    if not b.dns:
        raise HTTPException(400, "Choose at least one account")
    if len(b.dns) > 5000:
        raise HTTPException(400, "At most 5000 accounts at a time")
    if b.action == "delete":
        permissions.require(ad.session, "objects.delete")
    if b.action == "move":
        permissions.require(ad.session, "objects.edit")
        if not b.target_ou or not ad.get(b.target_ou, ["1.1"]):
            raise HTTPException(400, "Choose the OU to move them to")
    cutoff = adutil.now_filetime() - max(b.days, 14) * DAY
    today = dt.date.today().isoformat()
    results = []
    for dn in dict.fromkeys(b.dns):
        e = ad.get(dn, ATTRS)
        r = {"dn": dn, "name": adutil.rdn_value(dn), "ok": False, "done": []}
        results.append(r)
        if not e:
            r["error"] = "not found (already deleted or moved?)"
            continue
        why = _protected_reason(ad, e)
        if why:
            r["error"] = f"skipped: {why}"
            continue
        act = _activity(e)
        if act and act > cutoff:
            r["error"] = f"skipped: active since the scan ({adutil.filetime_to_iso(act)[:10]})"
            continue
        try:
            uac = _int(adutil.first(e, "userAccountControl"))
            if b.action == "delete":
                ad.delete(dn, recursive=True)
                r["done"].append("deleted")
            else:
                if (b.action == "disable" or b.disable_too) and not uac & 2:
                    ch = {"userAccountControl": ("replace", [str(uac | 2)])}
                    if b.note:
                        last = adutil.filetime_to_iso(act)[:10] if act else "never"
                        old = adutil.first(e, "description", "") or ""
                        note = f"Disabled {today}: inactive (last sign-in {last})" + (f" | {old}" if old else "")
                        ch["description"] = ("replace", [note[:1024]])
                    ad.modify(dn, ch)
                    r["done"].append("disabled")
                if b.action == "move":
                    if adutil.parent_dn(dn).lower() != b.target_ou.lower():
                        ad.rename(dn, adutil.split_dn(dn)[0], b.target_ou)
                        r["dn_new"] = adutil.split_dn(dn)[0] + "," + b.target_ou
                        r["done"].append(f"moved to {adutil.rdn_value(b.target_ou)}")
                if not r["done"]:
                    r["done"].append("already disabled")
            r["ok"] = True
        except LdapError as ex:
            r["error"] = ex.message
    ok = [r for r in results if r["ok"]]
    audit(ad, f"macro.stale_{b.action}", f"{len(ok)} account(s)", len(ok) == len(results),
          {"days": b.days, "target_ou": b.target_ou, "done": [r["dn"] for r in ok][:500],
           "failed": [{"dn": r["dn"], "error": r.get("error")} for r in results if not r["ok"]][:200]})
    return {"results": results, "ok": len(ok), "failed": len(results) - len(ok)}
