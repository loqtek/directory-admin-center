"""Custom macros: build your own from steps.

A custom macro asks the operator for some fields, works out which objects to act on (none, ones the operator
picks, or everything in an OU / group / LDAP filter), then runs its steps for each of them. Texts may use
{field} placeholders with the same filters as the onboarding macros, plus {target.<attribute>}.

Every step needs the permission its action normally needs: from whoever saves the macro (so nobody can plant
a step they couldn't do themselves) and from whoever runs it.
"""
import json
import re
import time
import urllib.error
import urllib.request

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from .. import adutil, crypto, dcstore, permissions
from ..ldapconn import AD, LdapError
from ..remote import Remote, RemoteError
from ..sessions import audit, get as get_session
from .objects import NewUser, create_user, group_type_value, set_enabled

router = APIRouter(prefix="/api/macros", tags=["macros"])

MAX_TARGETS = 500
FIELD_TYPES = ("text", "multiline", "number", "date", "checkbox", "select", "password", "user", "group", "computer", "ou")
TARGET_FILTERS = {"user": "(&(objectCategory=person)(objectClass=user))", "computer": "(objectCategory=computer)", "group": "(objectCategory=group)"}


class StepError(Exception):
    pass


# ------------------------------------------------------------------ placeholders
_PH = re.compile(r"\{([A-Za-z_][\w.-]*)((?:\|[^{}|]*)*)\}")


def _lookup(ctx: dict, key: str):
    """Value for {key}; None when there's no such placeholder (the text is then left alone)."""
    if key in ctx:
        return ctx[key]
    if key.startswith("target.") and ctx.get("__target"):
        name = key[7:].lower()
        e = ctx["__target"]
        if name == "dn":
            return e["dn"]
        for k, v in e["attributes"].items():
            if k.lower() == name:
                return [x for x in v if isinstance(x, str)]
        return ""
    return None


def fill(template, ctx: dict, escape=lambda x: x) -> str:
    """Replace the placeholders that exist. Anything else in braces (JSON, awk, shell) stays as it is."""
    from .macros import apply_filters

    def rep(m):
        v = _lookup(ctx, m.group(1))
        if v is None:
            return "" if m.group(1).startswith("target.") else m.group(0)
        if isinstance(v, list):
            v = ", ".join(str(x) for x in v)
        if isinstance(v, bool):
            v = "yes" if v else "no"
        return escape(apply_filters(str(v if v is not None else ""), [f for f in m.group(2).split("|") if f]))
    return _PH.sub(rep, str(template if template is not None else ""))


def _dns(value, ctx) -> list:
    """DN parameters: fixed DNs and/or '{field}' references, as a list of DNs."""
    out = []
    for v in (value if isinstance(value, list) else [value]):
        m = re.fullmatch(r"\{([\w.-]+)\}", str(v or "").strip())
        got = _lookup(ctx, m.group(1)) if m else v
        out += got if isinstance(got, list) else [got]
    return [x for x in out if x]


def _one_dn(value, ctx, what):
    d = _dns(value, ctx)
    if not d:
        raise StepError(f"No {what} chosen")
    return d[0]


def _shell(template: str, ctx: dict, ps: bool):
    """A command with its placeholders turned into variables, so a value can never become part of the command."""
    names, quote, esc, out, i = {}, "", False, "", 0
    while i < len(template):
        m = _PH.match(template, i)
        if m and _lookup(ctx, m.group(1)) is not None:
            var = names.setdefault(m.group(0), f"ADAC_V{len(names) + 1}")
            ref = "${" + var + "}"
            out += ref if ps or quote == '"' else f"'\"{ref}\"'" if quote == "'" else f'"{ref}"'
            i = m.end()
            continue
        c = template[i]
        if not ps:
            if esc:
                esc = False
            elif c == "\\" and quote != "'":
                esc = True
            elif quote:
                quote = "" if c == quote else quote
            elif c in "'\"":
                quote = c
        out += c
        i += 1
    values = {var: fill(ph, ctx) for ph, var in names.items()}
    if ps:
        return "".join(f"${k}='" + v.replace("'", "''") + "'\n" for k, v in values.items()) + out
    return "".join(f"{k}='" + v.replace("'", "'\\''") + "'\n" for k, v in values.items()) + "{\n" + out + "\n} </dev/null\n"


# ------------------------------------------------------------------ the actions
def _t(ctx):
    if not ctx.get("__target"):
        raise StepError("This step needs an object to act on")
    return ctx["__target"]["dn"]


def _do_password(ad, p, ctx):
    dn = _t(ctx)
    typed = fill(p.get("password"), ctx)
    pw = typed or crypto.generate_password()
    ad.set_password(dn, pw)
    ad.modify(dn, {"pwdLastSet": ("replace", ["0" if p.get("must_change", True) else "-1"]), "lockoutTime": ("replace", ["0"])})
    return {"detail": "New password set", "secret": None if typed else pw}  # a made-up one has to be shown


def _do_attr(ad, p, ctx):
    attr, mode, val = p["attribute"], p.get("mode") or "replace", fill(p.get("value"), ctx).strip()
    if mode == "clear":
        ad.modify(_t(ctx), {attr: ("replace", [])})
    elif not val:
        raise StepError(f"Nothing to put into {attr}")
    else:
        ad.modify(_t(ctx), {attr: ({"replace": "replace", "add": "add", "remove": "delete"}[mode], [val])})
    return f"{attr} cleared" if mode == "clear" else f"{attr}: {val}"


def _groups(ad, p, ctx, op):
    dn, done = _t(ctx), []
    for g in _dns(p.get("groups"), ctx):
        e = ad.get(g, ["member"])
        if not e:
            raise StepError(f"Group not found: {adutil.rdn_value(g)}")
        inside = dn.lower() in {m.lower() for m in e["attributes"].get("member", [])}
        if inside != (op == "add"):
            ad.modify(g, {"member": ("add" if op == "add" else "delete", [dn])})
            done.append(adutil.rdn_value(g))
    return ("Added to " if op == "add" else "Removed from ") + ", ".join(done) if done else "Nothing to change"


def _all_groups(ad, p, ctx):
    e = ad.get(_t(ctx), ["memberOf"])
    keep = {g.lower() for g in _dns(p.get("keep"), ctx)}
    out = [g for g in e["attributes"].get("memberOf", []) if g.lower() not in keep]
    for g in out:
        ad.modify(g, {"member": ("delete", [e["dn"]])})
    return "Removed from " + ", ".join(adutil.rdn_value(g) for g in out) if out else "Wasn't in any group"


def _retarget(ad, ctx, dn):
    ctx["__target"] = ad.get(dn) or {"dn": dn, "attributes": {}}


def _move(ad, p, ctx):
    dn, ou = _t(ctx), _one_dn(p.get("ou"), ctx, "OU")
    rdn = adutil.split_dn(dn)[0]
    if adutil.parent_dn(dn).lower() == ou.lower():
        return "Already there"
    ad.rename(dn, rdn, ou)
    _retarget(ad, ctx, f"{rdn},{ou}")
    return f"Moved to {adutil.rdn_value(ou)}"


def _rename(ad, p, ctx):
    dn, name = _t(ctx), fill(p.get("name"), ctx).strip()
    if not name:
        raise StepError("The new name is empty")
    rdn = adutil.split_dn(dn)[0].split("=", 1)[0] + "=" + adutil.escape_rdn(name)
    ad.rename(dn, rdn)
    _retarget(ad, ctx, f"{rdn},{adutil.parent_dn(dn)}")
    return f"Renamed to {name}"


def _expiry(ad, p, ctx):
    raw = fill(p.get("days"), ctx).strip()
    if raw == "":
        ad.modify(_t(ctx), {"accountExpires": ("replace", ["0"])})
        return "Never expires"
    try:
        days = int(raw)
    except ValueError:
        raise StepError(f"'{raw}' isn't a number of days")
    ad.modify(_t(ctx), {"accountExpires": ("replace", [str(adutil.now_filetime() + days * 864_000_000_000)])})
    return f"Expires in {days} days"


def _protected(ad, dn):
    e = ad.get(dn, ["isCriticalSystemObject", "userAccountControl"])
    if not e:
        raise StepError("Not found")
    if str(adutil.first(e, "isCriticalSystemObject", "")).upper() == "TRUE" or int(adutil.first(e, "userAccountControl", 0) or 0) & 0x2000:
        raise StepError("Built-in accounts and domain controllers can't be deleted by a macro")


def _delete(ad, p, ctx):
    dn = _t(ctx)
    _protected(ad, dn)
    ad.delete(dn)
    ctx["__target"] = None
    return "Deleted"


def _new_user(ad, p, ctx):
    g = lambda k: fill(p.get(k), ctx).strip()  # noqa: E731
    sam = g("username")
    if not sam:
        raise StepError("The username is empty")
    dn, pw, warn = create_user(ad, NewUser(parent=_one_dn(p.get("ou"), ctx, "OU"), givenName=g("first"), sn=g("last"), sAMAccountName=sam[:20],
                                           userPrincipalName=g("upn"), generate_password=not p.get("password"), password=g("password"),
                                           must_change=p.get("must_change", True)))
    _retarget(ad, ctx, dn)
    return {"detail": f"Created {dn}" + ("; " + "; ".join(warn) if warn else ""), "secret": pw}


def _new_group(ad, p, ctx):
    name = fill(p.get("name"), ctx).strip()
    if not name:
        raise StepError("The group name is empty")
    dn = f"CN={adutil.escape_rdn(name)},{_one_dn(p.get('ou'), ctx, 'OU')}"
    ad.add(dn, ["top", "group"], {"sAMAccountName": name, "groupType": str(group_type_value(p.get("scope") or "global", True)), "description": fill(p.get("description"), ctx)})
    _retarget(ad, ctx, dn)
    return f"Created {dn}"


def _new_ou(ad, p, ctx):
    name = fill(p.get("name"), ctx).strip()
    if not name:
        raise StepError("The OU name is empty")
    dn = f"OU={adutil.escape_rdn(name)},{_one_dn(p.get('parent'), ctx, 'OU')}"
    ad.add(dn, ["top", "organizationalUnit"], {})
    _retarget(ad, ctx, dn)
    return f"Created {dn}"


def _new_computer(ad, p, ctx):
    name = fill(p.get("name"), ctx).strip().upper()
    if not re.match(r"^[A-Z0-9][A-Z0-9-]{0,14}$", name):
        raise StepError("Computer names have 1-15 letters, digits or hyphens")
    dn = f"CN={name},{_one_dn(p.get('ou'), ctx, 'OU')}"
    ad.add(dn, ["top", "person", "organizationalPerson", "user", "computer"],
           {"sAMAccountName": name + "$", "userAccountControl": str(0x1000 | 0x20), "dNSHostName": f"{name.lower()}.{ad.info['domain']}"})
    _retarget(ad, ctx, dn)
    return f"Created {dn}"


def _dns_record(op):
    def run(ad, p, ctx):
        from .dcadmin import DnsIn, _dns_run
        g = lambda k: fill(p.get(k), ctx).strip()  # noqa: E731
        zone, name, data = g("zone") or ad.info["domain"], g("name"), g("data")
        if not name or not data:
            raise StepError("The record's name or value is empty")
        _dns_run(ad, op, DnsIn(zone=zone, name=name, type=p.get("type") or "A", data=data))
        return f"{name}.{zone} {p.get('type') or 'A'} {data}"
    return run


def _gpo(link):
    def run(ad, p, ctx):
        from . import gpo as g
        gpo, ou = _one_dn(p.get("gpo"), ctx, "GPO"), _one_dn(p.get("ou"), ctx, "OU")
        if link:
            g.link(g.LinkIn(container=ou, gpo_dn=gpo), ad)
        else:
            g.unlink(ou, gpo, ad)
        return ("Linked to " if link else "Unlinked from ") + adutil.rdn_value(ou)
    return run


def _find(ad, p, ctx):
    flt = fill(p.get("filter"), ctx, adutil.escape_filter).strip() or "(objectClass=*)"
    attrs = [a.strip() for a in (p.get("attributes") or "sAMAccountName, displayName").split(",") if re.match(r"^[\w;-]+$", a.strip())][:15]
    base = (_dns(p.get("base"), ctx) or [ad.base])[0]
    found = ad.search(base, flt, attrs=attrs, limit=2000)
    rows = []
    for e in found:
        row = {"dn": e["dn"]}
        for a in attrs:
            v = [x for k, vs in e["attributes"].items() if k.lower() == a.lower() for x in vs]
            row[a] = "; ".join((adutil.filetime_to_iso(x) or "never" if a.lower() in adutil.FILETIME_ATTRS else x) if isinstance(x, str) else "(binary)" for x in v)
        rows.append(row)
    return {"detail": f"{len(rows)} found", "table": {"columns": attrs, "rows": rows}}


def _command(ad, p, ctx):
    which = str(p.get("dc") or "current")
    dom = ad.info["domain"].lower()
    all_ = [d for d in dcstore.list_dcs(False) if d["domain"].lower() == dom and d["ssh"].get("enabled")]
    dcs = all_ if which == "all" else [d for d in [ad.dc if which == "current" else dcstore.get_dc(int(which))] if d]
    if not dcs:
        raise StepError("No domain controller with SSH to run this on")
    out, bad = [], []
    for d in dcs:
        with Remote(d) as r:
            if r.windows:
                res = r.powershell(_shell(p["command"], ctx, True), timeout=300)
            else:
                res = r.run("sh -s", _shell(p["command"], ctx, False), timeout=300)
        text = (res["stdout"] + res["stderr"]).strip()
        out.append((f"[{d['name']}]\n" if len(dcs) > 1 else "") + text)
        if res["code"] != 0:
            bad.append(f"{d['name']}: exit code {res['code']}")
    res = {"detail": "Ran on " + ", ".join(d["name"] for d in dcs), "output": "\n".join(out)[-20000:]}
    ctx["output"] = "\n".join(out)[-4000:]
    if bad:
        raise StepError("; ".join(bad) + ("\n" + res["output"][-1500:] if res["output"] else ""))
    return res


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _webhook(ad, p, ctx):
    url = p["url"].strip()
    body = fill(p.get("body"), ctx, lambda v: json.dumps(v)[1:-1]).strip()
    try:
        json.loads(body or "{}")
    except ValueError as e:
        raise StepError(f"The message isn't valid JSON: {e}")
    req = urllib.request.Request(url, data=(body or "{}").encode(), method="POST", headers={"Content-Type": "application/json", "User-Agent": "webhook"})
    try:
        with urllib.request.build_opener(_NoRedirect()).open(req, timeout=15) as r:
            return f"Sent (HTTP {r.status})"
    except urllib.error.HTTPError as e:
        raise StepError(f"The service answered HTTP {e.code}")
    except OSError as e:
        raise StepError(f"Couldn't send it: {getattr(e, 'reason', e)}")


def _wait(ad, p, ctx):
    n = max(0, min(int(fill(p.get("seconds"), ctx) or 0), 60))
    time.sleep(n)
    return f"Waited {n} s"


P = lambda key, label, kind="template", **kw: {"key": key, "label": label, "kind": kind, **kw}  # noqa: E731
OU = lambda key="ou", label="OU": P(key, label, "ou", required=True)  # noqa: E731
MUST = P("must_change", "They must change it at next sign-in", "bool", default=True)
REC = [P("zone", "Zone", hint="Empty: this domain"), P("name", "Name", required=True, hint="For example intranet"),
       P("type", "Type", "select", options=["A", "AAAA", "CNAME", "TXT", "PTR"], default="A"), P("data", "Value", required=True, hint="For example 10.0.0.20")]

# id, group, label, needs a target, permission, parameters, run(ad, params, ctx), sentence for the preview
_A = [
    ("enable", "Account", "Enable the account", True, "users.enable", [], lambda ad, p, c: set_enabled(ad, _t(c), True) or "Enabled"),
    ("disable", "Account", "Disable the account", True, "users.enable", [], lambda ad, p, c: set_enabled(ad, _t(c), False) or "Disabled"),
    ("unlock", "Account", "Unlock the account", True, "users.password", [], lambda ad, p, c: ad.modify(_t(c), {"lockoutTime": ("replace", ["0"])}) or "Unlocked"),
    ("reset_password", "Account", "Reset the password", True, "users.password", [P("password", "New password", hint="Empty: make up a random one and show it. Or a password field, such as {password}"), MUST], _do_password),
    ("set_expiry", "Account", "Set when the account expires", True, "users.manage", [P("days", "In how many days", hint="Empty: never")], _expiry),
    ("set_attribute", "Change an object", "Set an attribute", True, "objects.edit", [
        P("attribute", "Attribute", "attr", required=True, hint="For example description or department"),
        P("mode", "How", "select", options=["replace", "add", "remove", "clear"], default="replace"), P("value", "Value")], _do_attr),
    ("add_to_group", "Change an object", "Add to groups", True, "groups.members", [P("groups", "Groups", "groups", required=True)], lambda ad, p, c: _groups(ad, p, c, "add")),
    ("remove_from_group", "Change an object", "Remove from groups", True, "groups.members", [P("groups", "Groups", "groups", required=True)], lambda ad, p, c: _groups(ad, p, c, "remove")),
    ("remove_all_groups", "Change an object", "Remove from every group", True, "groups.members", [P("keep", "Except these", "groups")], _all_groups),
    ("move", "Change an object", "Move to an OU", True, "objects.edit", [OU()], _move),
    ("rename", "Change an object", "Rename", True, "objects.edit", [P("name", "New name", required=True)], _rename),
    ("delete", "Change an object", "Delete", True, "objects.delete", [], _delete),
    ("create_user", "Create", "Create a user", False, "users.manage", [
        OU(), P("first", "First name"), P("last", "Last name"), P("username", "Username", required=True, hint="For example {first|first:1|lower}{last|lower|ascii}"),
        P("upn", "Sign-in name (UPN)", hint="Empty: username@domain"), P("password", "Password", hint="Empty: random"), MUST], _new_user),
    ("create_group", "Create", "Create a group", False, "groups.manage", [
        OU(), P("name", "Name", required=True), P("scope", "Scope", "select", options=["global", "domainlocal", "universal"], default="global"), P("description", "Description")], _new_group),
    ("create_ou", "Create", "Create an OU", False, "ous.manage", [OU("parent", "Inside"), P("name", "Name", required=True)], _new_ou),
    ("create_computer", "Create", "Pre-stage a computer", False, "computers.manage", [OU(), P("name", "Computer name", required=True)], _new_computer),
    ("dns_add", "DNS and Group Policy", "Add a DNS record", False, "dns.edit", REC, _dns_record("add")),
    ("dns_delete", "DNS and Group Policy", "Delete a DNS record", False, "dns.edit", REC, _dns_record("delete")),
    ("gpo_link", "DNS and Group Policy", "Link a GPO", False, "gpo.link", [P("gpo", "GPO", "gpo", required=True), OU("ou", "To this OU")], _gpo(True)),
    ("gpo_unlink", "DNS and Group Policy", "Unlink a GPO", False, "gpo.link", [P("gpo", "GPO", "gpo", required=True), OU("ou", "From this OU")], _gpo(False)),
    ("find", "Other", "Find and list objects", False, None, [
        P("filter", "LDAP filter", required=True, hint="For example (&(objectClass=user)(department={dept}))"), P("attributes", "Columns", "text", hint="Attribute names, separated by commas"),
        P("base", "Only in this OU", "ou")], _find),
    ("command", "Other", "Run a command on a domain controller", False, "dcs.manage", [
        P("dc", "On", "dc", default="current"), P("command", "Command", "command", required=True,
          hint="Shell on Samba, PowerShell on Windows, as the DC's SSH user. Placeholders are passed safely as values; don't put quotes around them.")], _command),
    ("webhook", "Other", "Send a message to a web service", False, None, [
        P("url", "Address", "text", required=True, hint="For example a Teams or Slack webhook"), P("body", "Message (JSON)", "textarea", hint='For example {"text": "{operator} locked {target.sAMAccountName}"}')], _webhook),
    ("wait", "Other", "Wait", False, None, [P("seconds", "Seconds (at most 60)", default="5")], _wait),
]
ACTIONS = {a[0]: {"id": a[0], "group": a[1], "label": a[2], "target": a[3], "perm": a[4], "params": a[5], "run": a[6]} for a in _A}
SAVE_PERM = {"webhook": "settings.manage"}  # makes the server send data out, so only admins may add it


@router.get("/actions")
def actions(request: Request):
    get_session(request)
    return {"actions": [{k: v for k, v in a.items() if k != "run"} for a in ACTIONS.values()], "field_types": FIELD_TYPES,
            "dcs": [{"id": d["id"], "name": d["name"]} for d in dcstore.list_dcs(False) if d["ssh"].get("enabled")]}


# ------------------------------------------------------------------ saving
def validate(session, m: dict):
    c = m.get("custom")
    if not isinstance(c, dict):
        raise HTTPException(400, "The macro has no steps")
    keys = set()
    for f in c.get("fields") or []:
        if not re.match(r"^[A-Za-z_]\w{0,30}$", f.get("key") or ""):
            raise HTTPException(400, f"Field “{f.get('label') or '?'}” needs a short name made of letters, digits and _ (starting with a letter)")
        if f["key"].lower() in keys or f["key"] in ("domain", "netbios", "date", "operator", "output", "target"):
            raise HTTPException(400, f"The field name “{f['key']}” is already taken")
        keys.add(f["key"].lower())
        if f.get("type") not in FIELD_TYPES:
            raise HTTPException(400, f"Field “{f['key']}” has an unknown type")
    t = c.get("target") or {}
    mode = t.get("mode") or "none"
    if mode not in ("none", "ask", "ou", "group", "filter"):
        raise HTTPException(400, "Unknown target")
    if mode in ("ou", "group") and not t.get(mode):
        raise HTTPException(400, f"Choose the {'OU' if mode == 'ou' else 'group'} the macro works on")
    if mode == "filter" and not re.match(r"^\(.*\)$", (t.get("filter") or "").strip()):
        raise HTTPException(400, "The target's LDAP filter must be in parentheses, for example (department=Sales)")
    steps = c.get("steps") or []
    if not steps:
        raise HTTPException(400, "Add at least one step")
    creates = False
    for i, st in enumerate(steps, 1):
        a = ACTIONS.get(st.get("action"))
        if not a:
            raise HTTPException(400, f"Step {i}: unknown action")
        for perm in (a["perm"], SAVE_PERM.get(a["id"])):
            if perm:
                permissions.require(session, perm)
        if a["target"] and mode == "none" and not creates:
            raise HTTPException(400, f"Step {i} ({a['label']}) needs an object to act on: choose what the macro works on, or create one in an earlier step")
        creates = creates or a["id"].startswith("create_")
        for p in a["params"]:
            if p.get("required") and not (st.get("params") or {}).get(p["key"]):
                raise HTTPException(400, f"Step {i} ({a['label']}): fill in “{p['label']}”")
        if a["id"] == "webhook" and not re.match(r"^https?://\S+$", st["params"]["url"].strip()):
            raise HTTPException(400, f"Step {i}: the address must start with https://")
        if a["id"] == "set_attribute" and not re.match(r"^[A-Za-z][\w-]*$", st["params"]["attribute"]):
            raise HTTPException(400, f"Step {i}: “{st['params']['attribute']}” isn't an attribute name")


# ------------------------------------------------------------------ running
class CustomRun(BaseModel):
    values: dict = {}
    targets: list[str] = []
    dry_run: bool = False


def _targets(ad: AD, t: dict, picked: list, ctx: dict):
    mode = t.get("mode") or "none"
    if mode == "none":
        return [None]
    kinds = "".join(TARGET_FILTERS[k] for k in (t.get("kinds") or ["user"]) if k in TARGET_FILTERS) or TARGET_FILTERS["user"]
    kinds = f"(|{kinds})"
    if mode == "ask":
        if not picked:
            raise HTTPException(400, "Choose what to run this on")
        if len(picked) > 1 and not t.get("multiple"):
            raise HTTPException(400, "This macro runs on one object at a time")
        out = []
        for dn in dict.fromkeys(picked):
            hit = ad.search(dn, kinds, attrs=["*"], scope="base")
            if not hit:
                raise HTTPException(400, f"{adutil.rdn_value(dn)} isn't there, or isn't the kind of object this macro works on")
            out.append(hit[0])
    elif mode == "ou":
        out = ad.search(t["ou"], kinds, attrs=["*"], scope="sub" if t.get("recursive", True) else "one", limit=MAX_TARGETS + 1)
    elif mode == "group":
        rule = ":1.2.840.113556.1.4.1941:" if t.get("recursive") else ""
        out = ad.search(ad.base, f"(&{kinds}(memberOf{rule}={adutil.escape_filter(t['group'])}))", attrs=["*"], limit=MAX_TARGETS + 1)
    else:
        out = ad.search(ad.base, f"(&{kinds}{fill(t['filter'], ctx, adutil.escape_filter)})", attrs=["*"], limit=MAX_TARGETS + 1)
    if len(out) > MAX_TARGETS:
        raise HTTPException(400, f"That's more than {MAX_TARGETS} objects. Narrow the macro down.")
    return out


def _when(st, ctx) -> bool:
    w = st.get("when") or {}
    if not w.get("field"):
        return True
    v = _lookup(ctx, w["field"])
    v = ", ".join(v) if isinstance(v, list) else ("yes" if v is True else "no" if v is False else str(v or ""))
    want = fill(w.get("value"), ctx)
    return {"is": v.lower() == want.lower(), "isnot": v.lower() != want.lower(), "filled": v not in ("", "no"), "empty": v in ("", "no")}.get(w.get("op") or "filled", True)


def _preview(a, p, ctx, secrets):
    bits = []
    for d in a["params"]:
        v = p.get(d["key"])
        if v in (None, "", []) or d["kind"] == "bool":
            continue
        if d["kind"] in ("ou", "groups", "gpo"):
            v = ", ".join(adutil.rdn_value(x) if "=" in x else x for x in _dns(v, ctx))
        elif d["kind"] == "dc":
            v = {"current": "this DC", "all": "every DC"}.get(str(v)) or (dcstore.get_dc(int(v)) or {}).get("name", "?")
        elif d["kind"] not in ("select", "attr"):
            v = fill(v, {**ctx, **{k: "••••" for k in secrets}})
        bits.append(f"{d['label']}: {v}")
    return "; ".join(bits)


def run(ad: AD, macro: dict, body: CustomRun):
    c = macro["custom"]
    s = ad.session
    for st in c["steps"]:
        perm = ACTIONS[st["action"]]["perm"]
        if perm:
            permissions.require(s, perm)
    from .macros import _context
    ctx, missing, secrets = {}, [], set()
    for f in c.get("fields") or []:
        v = body.values.get(f["key"])
        if v in (None, "", []):
            v = f.get("default") or ("" if f["type"] != "checkbox" else False)
        if f["type"] == "checkbox":
            v = v in (True, "true", "yes", "1")
        if f["type"] == "select" and v and f.get("choices") and v not in f["choices"]:
            raise HTTPException(400, f"“{v}” isn't one of the choices for {f['label']}")
        if f["type"] == "number" and v != "" and not re.match(r"^-?\d+$", str(v)):
            raise HTTPException(400, f"{f['label']} must be a number")
        if f.get("required") and v in (None, "", [], False):
            missing.append(f.get("label") or f["key"])
        if f["type"] == "password":
            secrets.add(f["key"])
        ctx[f["key"]] = v
    if missing:
        raise HTTPException(400, "Fill in: " + ", ".join(missing))
    ctx = _context(ad, ctx)
    targets = _targets(ad, c.get("target") or {}, body.targets, ctx)
    results = []
    for target in targets:
        tctx = {**ctx, "__target": target}
        row = {"target": target["dn"] if target else None, "name": adutil.first(target, "displayName") or adutil.rdn_value(target["dn"]) if target else "", "steps": [], "ok": True}
        results.append(row)
        for st in c["steps"]:
            a, p = ACTIONS[st["action"]], st.get("params") or {}
            item = {"label": st.get("title") or a["label"], "action": a["id"]}
            row["steps"].append(item)
            try:
                if not _when(st, tctx):
                    item.update(state="skipped", detail="Its condition isn't met")
                    continue
                if body.dry_run:
                    item.update(state="planned", detail=_preview(a, p, tctx, secrets))
                    continue
                got = a["run"](ad, p, tctx)
                item.update(state="ok", **(got if isinstance(got, dict) else {"detail": got or ""}))
            except (StepError, LdapError, RemoteError, HTTPException, ValueError) as e:
                item.update(state="failed", detail=str(getattr(e, "message", None) or getattr(e, "detail", None) or e))
                row["ok"] = False
                if st.get("on_error") != "continue":
                    break
    ok = all(r["ok"] for r in results)
    if not body.dry_run:
        audit(ad, "macro.custom", macro["name"], ok, {
            "values": {k: "(hidden)" if k in secrets else v for k, v in body.values.items()}, "targets": [r["target"] for r in results if r["target"]][:200],
            "steps": [{"target": r["target"], **{k: str(x.get(k))[:200] for k in ("label", "state", "detail")}} for r in results for x in r["steps"]][:300]})
    return {"done": not body.dry_run, "ok": ok, "results": results}
