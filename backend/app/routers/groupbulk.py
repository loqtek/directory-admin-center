"""Macro: add or remove many members to/from one or more groups.

Members come from a pasted list (usernames, UPNs, email addresses, DNs, display names, computer names;
one per line or comma/semicolon separated, CSV columns are fine), everything in an OU, the members of
another group, or an LDAP filter. /preview resolves and shows exactly what would change; /apply does it.
"""
import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import adutil
from ..ldapconn import AD, LdapError
from ..sessions import ad_dep, audit

router = APIRouter(prefix="/api/macros/groups", tags=["macros-groups"])

KINDS = {
    "user": "(&(objectCategory=person)(objectClass=user))",
    "computer": "(objectClass=computer)",
    "group": "(objectClass=group)",
    "contact": "(objectClass=contact)",
}
ATTRS = ["sAMAccountName", "displayName", "name", "objectClass", "userPrincipalName", "mail", "memberOf"]
MAX_MEMBERS = 5000


class Source(BaseModel):
    mode: str = "list"        # list | ou | group | filter
    text: str = ""            # list
    ou: str = ""              # ou
    recursive: bool = True    # ou: include sub-OUs
    group: str = ""           # group: copy its members
    nested: bool = False      # group: also members of nested groups
    ldap_filter: str = ""     # filter
    kinds: list[str] = ["user"]  # ou / filter / group: which object types


class BulkIn(BaseModel):
    groups: list[str]          # DNs of the target groups
    action: str = "add"        # add | remove
    source: Source


def _kind(e) -> str:
    oc = [c.lower() for c in e["attributes"].get("objectClass", [])]
    return "computer" if "computer" in oc else "group" if "group" in oc else "contact" if "contact" in oc else "user"


def _row(e, given=None):
    return {"input": given, "dn": e["dn"], "kind": _kind(e),
            "name": adutil.first(e, "displayName") or adutil.first(e, "name") or adutil.rdn_value(e["dn"]),
            "account": adutil.first(e, "userPrincipalName") or adutil.first(e, "sAMAccountName") or ""}


def _tokens(text: str):
    """Split a pasted list: lines, commas, semicolons, tabs. DNs contain commas, so a line with '=' is kept whole."""
    out = []
    for line in text.replace("\r", "").split("\n"):
        line = line.strip().strip('"')
        if not line or line.startswith("#"):
            continue
        if re.match(r"^(CN|OU|DC|UID)=", line, re.I):
            out.append(line)
            continue
        for t in re.split(r"[,;\t]+", line):
            t = t.strip().strip('"')
            if t and t.lower() not in ("username", "samaccountname", "upn", "email", "mail", "name", "user", "member"):
                out.append(t)
    seen, uniq = set(), []
    for t in out:
        if t.lower() not in seen:
            seen.add(t.lower())
            uniq.append(t)
    return uniq


def _resolve_token(ad: AD, t: str):
    if "=" in t and "," in t:
        e = ad.get(t, ATTRS)
        return [e] if e else []
    v = t.split("\\", 1)[1] if "\\" in t else t
    f = adutil.escape_filter(v)
    if "@" in v:
        local, _, dom = v.partition("@")
        # accounts without a UPN (e.g. the built-in Administrator) still match name@<this domain>
        same = dom.lower() in (ad.info["domain"].lower(), (ad.info.get("netbios") or "").lower())
        flt = (f"(|(userPrincipalName={f})(mail={f})(proxyAddresses=smtp:{f})"
               + (f"(sAMAccountName={adutil.escape_filter(local)})" if same else "") + ")")
    else:
        flt = (f"(|(sAMAccountName={f})(sAMAccountName={f}$)(cn={f})(displayName={f}))")
    return ad.search(ad.base, f"(&(|{''.join(KINDS.values())}){flt})", attrs=ATTRS, limit=10)


def _kinds_filter(kinds):
    ks = [KINDS[k] for k in kinds if k in KINDS] or [KINDS["user"]]
    return ks[0] if len(ks) == 1 else "(|" + "".join(ks) + ")"


def resolve(ad: AD, s: Source):
    resolved, unresolved, ambiguous = [], [], []
    if s.mode == "list":
        toks = _tokens(s.text)
        if len(toks) > MAX_MEMBERS:
            raise HTTPException(400, f"At most {MAX_MEMBERS} entries at a time")
        for t in toks:
            hits = _resolve_token(ad, t)
            if not hits:
                unresolved.append(t)
            elif len(hits) > 1:
                exact = [h for h in hits if (adutil.first(h, "sAMAccountName") or "").lower() in (t.lower(), t.lower() + "$")
                         or (adutil.first(h, "userPrincipalName") or "").lower() == t.lower()]
                if len(exact) == 1:
                    resolved.append(_row(exact[0], t))
                else:
                    ambiguous.append({"input": t, "matches": [_row(h, t) for h in hits]})
            else:
                resolved.append(_row(hits[0], t))
    elif s.mode == "ou":
        if not s.ou:
            raise HTTPException(400, "Choose an OU")
        for e in ad.search(s.ou, _kinds_filter(s.kinds), attrs=ATTRS, scope="sub" if s.recursive else "one", limit=MAX_MEMBERS + 1):
            resolved.append(_row(e))
    elif s.mode == "group":
        if not s.group:
            raise HTTPException(400, "Choose the group to copy members from")
        g = adutil.escape_filter(s.group)
        flt = f"(memberOf:1.2.840.113556.1.4.1941:={g})" if s.nested else f"(memberOf={g})"
        for e in ad.search(ad.base, f"(&{_kinds_filter(s.kinds)}{flt})", attrs=ATTRS, limit=MAX_MEMBERS + 1):
            resolved.append(_row(e))
    elif s.mode == "filter":
        flt = s.ldap_filter.strip()
        if not (flt.startswith("(") and flt.endswith(")")):
            raise HTTPException(400, "An LDAP filter looks like (department=Sales)")
        try:
            rows = ad.search(ad.base, f"(&{_kinds_filter(s.kinds)}{flt})", attrs=ATTRS, limit=MAX_MEMBERS + 1)
        except LdapError as e:
            raise HTTPException(400, f"The filter didn't work: {e.message}")
        resolved += [_row(e) for e in rows]
    else:
        raise HTTPException(400, "Unknown source")
    if len(resolved) > MAX_MEMBERS:
        raise HTTPException(400, f"That's more than {MAX_MEMBERS} objects; narrow it down")
    seen, uniq = set(), []
    for r in resolved:
        if r["dn"].lower() not in seen:
            seen.add(r["dn"].lower())
            uniq.append(r)
    return uniq, unresolved, ambiguous


def _plan(ad: AD, b: BulkIn):
    if b.action not in ("add", "remove"):
        raise HTTPException(400, "action must be add or remove")
    if not b.groups:
        raise HTTPException(400, "Choose at least one group")
    members, unresolved, ambiguous = resolve(ad, b.source)
    groups = []
    for gdn in b.groups:
        g = ad.get(gdn, ["member", "name", "groupType", "objectSid"])
        if not g:
            groups.append({"dn": gdn, "name": adutil.rdn_value(gdn), "error": "Group not found", "change": [], "skip": []})
            continue
        cur = {m.lower() for m in g["attributes"].get("member", [])}
        change, skip = [], []
        for m in members:
            if m["dn"].lower() == gdn.lower():
                skip.append({**m, "why": "a group can't contain itself"})
            elif (m["dn"].lower() in cur) == (b.action == "add"):
                skip.append({**m, "why": "already a member" if b.action == "add" else "not a member"})
            else:
                change.append(m)
        groups.append({"dn": gdn, "name": adutil.first(g, "name") or adutil.rdn_value(gdn), "change": change, "skip": skip,
                       "current_count": len(cur)})
    return {"action": b.action, "members": members, "unresolved": unresolved, "ambiguous": ambiguous, "groups": groups,
            "total_changes": sum(len(g["change"]) for g in groups)}


@router.post("/preview")
def preview(b: BulkIn, ad: AD = Depends(ad_dep)):
    return _plan(ad, b)


@router.post("/apply")
def apply(b: BulkIn, ad: AD = Depends(ad_dep)):
    plan = _plan(ad, b)
    op = "add" if b.action == "add" else "delete"
    results = []
    for g in plan["groups"]:
        if g.get("error"):
            results.append({"group": g["name"], "dn": g["dn"], "ok": 0, "failed": [], "error": g["error"]})
            continue
        dns = [m["dn"] for m in g["change"]]
        ok, failed = 0, []
        for i in range(0, len(dns), 200):  # batches; on failure retry one by one to find the culprit(s)
            batch = dns[i:i + 200]
            try:
                ad.modify(g["dn"], {"member": (op, batch)})
                ok += len(batch)
            except LdapError:
                for d in batch:
                    try:
                        ad.modify(g["dn"], {"member": (op, [d])})
                        ok += 1
                    except LdapError as e:
                        failed.append({"dn": d, "name": adutil.rdn_value(d), "error": e.message})
        results.append({"group": g["name"], "dn": g["dn"], "ok": ok, "failed": failed, "skipped": len(g["skip"])})
        audit(ad, f"groups.bulk_{b.action}", g["dn"], not failed,
              {"count": ok, "failed": failed[:50], "source": b.source.mode, "members": dns[:200]})
    return {"action": b.action, "results": results, "unresolved": plan["unresolved"], "ambiguous": plan["ambiguous"],
            "ok": all(not r["failed"] and not r.get("error") for r in results)}
