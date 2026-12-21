"""Onboarding / offboarding macros.

A macro decides which fields the operator has to fill in; everything else is
computed from templates such as ``{givenName|first:1|lower}{sn|lower|ascii}``.
"""
import datetime as dt
import re
import unicodedata

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .. import adutil, crypto, db, linked
from ..ldapconn import AD, LdapError
from ..msgraph import GraphError
from .. import permissions
from ..sessions import ad_dep, audit, get as get_session
from .m365 import MsAccount, create_for_ad
from .objects import NewUser, create_user, set_enabled, with_microsoft

router = APIRouter(prefix="/api/macros", tags=["macros"])

TEMPLATE_RE = re.compile(r"\{([^{}]+)\}")

DEFAULT_MACROS = [
    {
        "name": "Standard new hire",
        "type": "onboard",
        "description": "Creates an enabled user with a generated password and default groups.",
        "onboard": {
            "parent": "",
            "prompt_ou": True,
            "ou_choices": [],
            "cn_template": "{givenName} {sn}",
            "groups": [],
            "prompt_groups": False,
            "password_mode": "generate",
            "must_change": True,
            "enabled": True,
            "password_never_expires": False,
            "copy_groups_from": "",
            "fields": [
                {"attr": "givenName", "label": "First name", "prompt": True, "required": True, "default": ""},
                {"attr": "sn", "label": "Last name", "prompt": True, "required": True, "default": ""},
                {"attr": "title", "label": "Job title", "prompt": True, "required": False, "default": ""},
                {"attr": "department", "label": "Department", "prompt": True, "required": False, "default": ""},
                {"attr": "manager", "label": "Manager", "prompt": True, "required": False, "default": "", "kind": "user"},
                {"attr": "displayName", "label": "Display name", "prompt": False, "default": "{givenName} {sn}"},
                {"attr": "sAMAccountName", "label": "Username", "prompt": False,
                 "default": "{givenName|first:1|lower|ascii}{sn|lower|ascii|first:19}"},
                {"attr": "userPrincipalName", "label": "UPN", "prompt": False,
                 "default": "{givenName|lower|ascii}.{sn|lower|ascii}@{upn_suffix}"},
                {"attr": "mail", "label": "Email", "prompt": False, "default": "{givenName|lower|ascii}.{sn|lower|ascii}@{domain}"},
            ],
        },
    },
    {
        "name": "Standard leaver",
        "type": "offboard",
        "description": "Disables the account, scrambles the password, strips groups and moves it to a disabled OU.",
        "offboard": {
            "fields": [
                {"key": "reason", "label": "Reason", "required": False},
                {"key": "ticket", "label": "Ticket #", "required": False},
            ],
            "steps": [
                {"id": "disable", "enabled": True, "locked": True},
                {"id": "reset_password", "enabled": True},
                {"id": "remove_groups", "enabled": True, "params": {"keep": []}},
                {"id": "description", "enabled": True,
                 "params": {"template": "Disabled {date} by {operator}. {reason} {ticket}"}},
                {"id": "clear_manager", "enabled": False},
                {"id": "hide_gal", "enabled": False},
                {"id": "expire_now", "enabled": False},
                {"id": "move", "enabled": False, "params": {"target": ""}},
                {"id": "set_attributes", "enabled": False, "params": {"attributes": {}}},
            ],
        },
    },
]

STEP_LABELS = {
    "disable": "Disable the account",
    "block_accounts": "Block their Google, Microsoft 365 and mail server accounts",
    "reset_password": "Reset password to a random value",
    "remove_groups": "Remove from all groups (except kept groups)",
    "description": "Stamp the description",
    "clear_manager": "Clear manager",
    "hide_gal": "Hide from address lists (msExchHideFromAddressLists)",
    "expire_now": "Expire the account now",
    "move": "Move to OU",
    "set_attributes": "Set attributes",
    "remove_from": "Remove from specific groups",
}


def seed():
    if db.get_setting("macros_seeded"):
        return
    for m in DEFAULT_MACROS:
        db.doc_save("macros", m)
    db.set_setting("macros_seeded", True)


# ------------------------------------------------------------------ templates
def _ascii(s: str) -> str:
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    return re.sub(r"[^A-Za-z0-9._-]", "", s)


def apply_filters(value: str, filters):
    for f in filters:
        name, _, arg = f.partition(":")
        name = name.strip().lower()
        if name == "lower":
            value = value.lower()
        elif name == "upper":
            value = value.upper()
        elif name == "title":
            value = value.title()
        elif name == "trim":
            value = value.strip()
        elif name == "ascii":
            value = _ascii(value)
        elif name == "nospace":
            value = value.replace(" ", "")
        elif name == "first":
            value = value[:int(arg or 1)]
        elif name == "last":
            value = value[-int(arg or 1):]
        elif name == "replace":
            a, _, b = arg.partition(":")
            value = value.replace(a, b)
        elif name == "default":
            value = value or arg
    return value


def render(template: str, values: dict) -> str:
    def rep(m):
        parts = m.group(1).split("|")
        key = parts[0].strip()
        v = values.get(key, "")
        if isinstance(v, list):
            v = ", ".join(str(x) for x in v)
        return apply_filters(str(v or ""), parts[1:])
    return TEMPLATE_RE.sub(rep, template or "").strip()


def _context(ad: AD, values: dict):
    ctx = dict(values)
    ctx.setdefault("domain", ad.info["domain"])
    ctx.setdefault("netbios", ad.info.get("netbios", ""))
    ctx.setdefault("date", dt.date.today().isoformat())
    ctx.setdefault("operator", ad.session.actor if getattr(ad, "session", None) else "")
    return ctx


# ------------------------------------------------------------------ CRUD
@router.get("")
def list_macros(request: Request):
    get_session(request)
    return db.doc_list("macros")


@router.get("/steps")
def step_labels(request: Request):
    get_session(request)
    return STEP_LABELS


# What's in the quick actions besides macros (which carry their own "quick" flag). Ids as in QuickActions.jsx.
QUICK_DEFAULT = ["onboard", "offboard", "password", "groups"]


@router.get("/quick")
def get_quick(request: Request):
    get_session(request)
    return {"builtin": db.get_setting("quick_actions", QUICK_DEFAULT)}


class QuickIn(BaseModel):
    builtin: list[str] = []
    macros: list[int] = []


@router.put("/quick")
def set_quick(body: QuickIn, request: Request):
    s = get_session(request)
    db.set_setting("quick_actions", [x for x in dict.fromkeys(body.builtin) if re.match(r"^[a-z]{1,20}$", x)])
    for m in db.doc_list("macros"):
        if bool(m.get("quick")) != (m["id"] in body.macros):
            m["quick"] = m["id"] in body.macros
            db.doc_save("macros", m)
    audit(s, "macro.quick_actions", "", True, body.dict())
    return {"ok": True}


@router.get("/{macro_id}")
def get_macro(macro_id: int, request: Request):
    get_session(request)
    m = db.doc_get("macros", macro_id)
    if not m:
        raise HTTPException(404, "Macro not found")
    return m


@router.post("")
def save_macro(body: dict, request: Request):
    s = get_session(request)
    permissions.require(s, "macros.manage")
    if body.get("type") not in ("onboard", "offboard", "custom") or not body.get("name"):
        raise HTTPException(400, "Macro needs a name and type")
    if body["type"] == "custom":
        from . import custommacros
        custommacros.validate(s, body)
    mid = db.doc_save("macros", body)
    audit(s, "macro.save", body["name"], True, {"id": mid})
    return {"id": mid}


@router.delete("/{macro_id}")
def delete_macro(macro_id: int, request: Request):
    s = get_session(request)
    permissions.require(s, "macros.manage")
    db.doc_delete("macros", macro_id)
    audit(s, "macro.delete", str(macro_id), True)
    return {"ok": True}


# ------------------------------------------------------------------ onboarding
class RunIn(BaseModel):
    values: dict = {}
    target_dn: str = ""          # offboarding
    targets: list[str] = []      # custom macros: what to run on
    steps: dict | None = None    # offboarding: {step_id: bool}
    dry_run: bool = False


def _onboard_plan(ad: AD, macro: dict, values: dict):
    cfg = macro["onboard"]
    ctx = _context(ad, values)
    attrs = {}
    missing = []
    # {upn_suffix}: the sign-in name suffix: the operator's choice (if the macro asks), else the macro's, else the domain
    suffix = ((values.get("__upn_suffix") if cfg.get("prompt_upn_suffix") else "") or cfg.get("upn_suffix") or "").strip().lower()
    if suffix and suffix != ad.info["domain"].lower():
        from .domain import upn_suffixes
        if suffix not in upn_suffixes(ad):
            missing.append(f"Sign-in name suffix '{suffix}' isn't set up for this domain (Domain > Overview)")
    ctx["upn_suffix"] = suffix or ad.info["domain"]
    # prompted fields first so computed templates can reference them
    for f in cfg["fields"]:
        if f.get("prompt"):
            v = values.get(f["attr"])
            if (v is None or v == "") and f.get("default"):
                v = render(f["default"], ctx)
            if f.get("required") and not v:
                missing.append(f.get("label") or f["attr"])
            ctx[f["attr"]] = v or ""
            attrs[f["attr"]] = v or ""
    for f in cfg["fields"]:
        if not f.get("prompt"):
            v = render(f.get("default", ""), ctx)
            ctx[f["attr"]] = v
            attrs[f["attr"]] = v
    parent = values.get("__ou") if cfg.get("prompt_ou") and values.get("__ou") else cfg.get("parent")
    if not parent:
        missing.append("Organizational unit")
    groups = list(cfg.get("groups") or [])
    if cfg.get("prompt_groups"):
        groups += [g for g in values.get("__groups") or [] if g not in groups]
    if cfg.get("copy_groups_from"):
        src = ad.get(cfg["copy_groups_from"], ["memberOf"])
        if src:
            groups += [g for g in src["attributes"].get("memberOf", []) if g not in groups]
    cn = render(cfg.get("cn_template") or "{displayName}", ctx) or attrs.get("displayName") or attrs.get("sAMAccountName")
    sam = attrs.pop("sAMAccountName", "") or ""
    upn = attrs.pop("userPrincipalName", "") or ""
    given, sn, display = attrs.pop("givenName", ""), attrs.pop("sn", ""), attrs.pop("displayName", "")
    initials = attrs.pop("initials", "")
    if not sam:
        missing.append("Username (sAMAccountName)")
    if len(sam) > 20:
        missing.append("Username is longer than 20 characters")
    # check uniqueness
    conflicts = []
    if sam:
        if ad.search(ad.base, f"(sAMAccountName={adutil.escape_filter(sam)})", attrs=["1.1"], limit=1):
            conflicts.append(f"Username '{sam}' already exists")
    if upn:
        if ad.search(ad.base, f"(userPrincipalName={adutil.escape_filter(upn)})", attrs=["1.1"], limit=1):
            conflicts.append(f"UPN '{upn}' already exists")
    password = None
    if cfg.get("password_mode") == "prompt":
        password = values.get("__password") or ""
        if not password:
            missing.append("Password")
    user = NewUser(parent=parent or "", givenName=given, sn=sn, initials=initials, cn=cn, displayName=display,
                   sAMAccountName=sam, userPrincipalName=upn, password=password or "",
                   generate_password=cfg.get("password_mode") != "prompt", must_change=cfg.get("must_change", True),
                   enabled=cfg.get("enabled", True), password_never_expires=cfg.get("password_never_expires", False),
                   attributes={k: v for k, v in attrs.items() if v not in ("", None) and not k.startswith("__")},
                   groups=groups)
    # the Microsoft 365 account, if the macro makes one: checked here, so a preview shows problems and nothing is half done
    ms, ms_warnings, mc = None, [], cfg.get("m365") or {}
    if mc.get("enabled"):
        address = f"{render(mc.get('address') or '{givenName|lower|ascii}.{sn|lower|ascii}', ctx).strip()}@{mc.get('domain') or ''}"
        ms = MsAccount(address=address, licences=mc.get("licences") or [], usageLocation=mc.get("usage_location") or "")
        if not missing:
            try:
                ms_warnings = with_microsoft(ad, user, ms)
            except GraphError as e:
                conflicts.append(e.message)
    # the same for Google and the mail server
    others, warnings = {}, {}
    for key in ("google", "stalwart"):
        c = cfg.get(key) or {}
        if c.get("enabled"):
            others[key] = linked.MailAccount(address=f"{render(c.get('address') or '{givenName|lower|ascii}.{sn|lower|ascii}', ctx).strip()}@{c.get('domain') or ''}", org_unit=c.get("org_unit") or "")
    if others and not missing:
        try:
            warnings = linked.prepare(ad, user, others, mail_set=bool(ms))
        except GraphError as e:
            conflicts.append(e.message)
    return user, missing, conflicts, ms, ms_warnings, others, warnings


def _run_onboard(ad: AD, macro: dict, body: RunIn):
    user, missing, conflicts, ms, ms_warnings, others, warned = _onboard_plan(ad, macro, body.values)
    preview = {
        "dn": f"CN={adutil.escape_rdn(user.cn)},{user.parent}" if user.parent else "",
        "sAMAccountName": user.sAMAccountName, "userPrincipalName": user.userPrincipalName,
        "displayName": user.displayName, "givenName": user.givenName, "sn": user.sn,
        "attributes": user.attributes, "groups": user.groups, "enabled": user.enabled,
        "must_change": user.must_change, "password_mode": "prompt" if not user.generate_password else "generate",
        "microsoft": {"address": ms.address, "warnings": ms_warnings} if ms else None,
        "accounts": {k: {"address": a.address, "warnings": warned.get(k, [])} for k, a in others.items()},
    }
    if body.dry_run or missing or conflicts:
        return {"preview": preview, "missing": missing, "conflicts": conflicts, "done": False}
    try:
        dn, generated, warnings = create_user(ad, user)
    except LdapError as e:
        audit(ad, "macro.onboard", user.sAMAccountName, False, {"macro": macro["name"], "error": e.message})
        raise
    audit(ad, "macro.onboard", dn, True, {"macro": macro["name"], "groups": user.groups, "warnings": warnings})
    out = {"preview": preview, "done": True, "dn": dn, "password": generated, "warnings": warnings,
           "missing": [], "conflicts": []}
    if ms:
        ms.password = generated or user.password
        out["microsoft"] = create_for_ad(ad, ms, dn, ms_warnings)
    out["accounts"] = linked.create(ad, others, dn, generated or user.password, warned)
    return out


# ------------------------------------------------------------------ offboarding
def _run_offboard(ad: AD, macro: dict, body: RunIn):
    cfg = macro["offboard"]
    if not body.target_dn:
        raise HTTPException(400, "Choose the user to offboard")
    target = ad.get(body.target_dn, ["memberOf", "displayName", "sAMAccountName", "userAccountControl",
                                     "description", "manager", "primaryGroupID", "mail", "userPrincipalName"])
    if not target:
        raise HTTPException(404, "User not found")
    missing = [f.get("label") or f["key"] for f in cfg.get("fields", []) if f.get("required")
               and not body.values.get(f["key"])]
    ctx = _context(ad, body.values)
    ctx.update({"displayName": adutil.first(target, "displayName", ""),
                "sAMAccountName": adutil.first(target, "sAMAccountName", "")})
    selected = []
    for st in cfg.get("steps", []):
        on = st.get("enabled", False)
        if body.steps is not None and not st.get("locked"):
            on = bool(body.steps.get(st["id"], on))
        if on:
            selected.append(st)
    groups = target["attributes"].get("memberOf", [])
    plan = []
    for st in selected:
        p = st.get("params") or {}
        item = {"id": st["id"], "label": STEP_LABELS.get(st["id"], st["id"])}
        if st["id"] == "remove_groups":
            keep = {g.lower() for g in p.get("keep", [])}
            item["groups"] = [g for g in groups if g.lower() not in keep]
        elif st["id"] == "remove_from":
            item["groups"] = [g for g in p.get("groups", []) if g.lower() in {x.lower() for x in groups}]
        elif st["id"] == "description":
            item["value"] = re.sub(r"\s+", " ", render(p.get("template", ""), ctx)).strip()
        elif st["id"] == "move":
            item["target"] = p.get("target") or body.values.get("__target_ou", "")
        elif st["id"] == "block_accounts":
            found = linked.of_user(ad, target["dn"], linked.addresses(target))
            item["value"] = ", ".join(f"{a['label']}: {a.get('address') or a['error']}" for a in found) or "None found"
        elif st["id"] == "set_attributes":
            item["attributes"] = {k: render(v, ctx) for k, v in (p.get("attributes") or {}).items()}
        plan.append(item)
    if body.dry_run or missing:
        return {"plan": plan, "missing": missing, "done": False,
                "user": {"dn": target["dn"], "displayName": ctx["displayName"], "sAMAccountName": ctx["sAMAccountName"],
                         "groups": groups}}
    dn = target["dn"]
    log = []
    for item in plan:
        try:
            sid = item["id"]
            if sid == "disable":
                set_enabled(ad, dn, False)
            elif sid == "reset_password":
                ad.set_password(dn, crypto.generate_password(24))
            elif sid in ("remove_groups", "remove_from"):
                failed = []
                for g in item["groups"]:
                    try:
                        ad.modify(g, {"member": ("delete", [dn])})
                    except LdapError as e:
                        failed.append(f"{adutil.rdn_value(g)}: {e.message}")
                item["removed"] = [g for g in item["groups"]]
                if failed:
                    raise LdapError("; ".join(failed))
            elif sid == "description":
                ad.modify(dn, {"description": ("replace", [item["value"]] if item["value"] else [])})
            elif sid == "block_accounts":
                linked.block_all(ad, dn, linked.addresses(target))
            elif sid == "clear_manager":
                ad.modify(dn, {"manager": ("replace", [])})
            elif sid == "hide_gal":
                ad.modify(dn, {"msExchHideFromAddressLists": ("replace", ["TRUE"])})
            elif sid == "expire_now":
                ad.modify(dn, {"accountExpires": ("replace", [str(adutil.now_filetime())])})
            elif sid == "set_attributes":
                for k, v in item["attributes"].items():
                    ad.modify(dn, {k: ("replace", [v] if v else [])})
            elif sid == "move":
                if not item.get("target"):
                    raise LdapError("No target OU configured")
                rdn = adutil.split_dn(dn)[0]
                ad.rename(dn, rdn, item["target"])
                dn = f"{rdn},{item['target']}"
            log.append({"step": item["label"], "ok": True})
        except (LdapError, GraphError) as e:
            log.append({"step": item["label"], "ok": False, "error": e.message})
    ok = all(x["ok"] for x in log)
    audit(ad, "macro.offboard", target["dn"], ok,
          {"macro": macro["name"], "steps": log, "removed_groups": next((i.get("groups") for i in plan
                                                                         if i["id"] == "remove_groups"), []),
           "values": body.values})
    return {"plan": plan, "log": log, "done": True, "ok": ok, "dn": dn, "missing": []}


@router.post("/{macro_id}/run")
def run(macro_id: int, body: RunIn, ad: AD = Depends(ad_dep)):
    m = db.doc_get("macros", macro_id)
    if not m:
        raise HTTPException(404, "Macro not found")
    if m["type"] == "onboard":
        return _run_onboard(ad, m, body)
    if m["type"] == "custom":
        from . import custommacros
        return custommacros.run(ad, m, custommacros.CustomRun(values=body.values, targets=body.targets, dry_run=body.dry_run))
    return _run_offboard(ad, m, body)


class BulkIn(BaseModel):
    rows: list[dict]
    dry_run: bool = False


@router.post("/{macro_id}/bulk")
def run_bulk(macro_id: int, body: BulkIn, ad: AD = Depends(ad_dep)):
    m = db.doc_get("macros", macro_id)
    if not m or m["type"] != "onboard":
        raise HTTPException(400, "Bulk runs are only for onboarding macros")
    results = []
    for row in body.rows[:1000]:
        try:
            results.append(_run_onboard(ad, m, RunIn(values=row, dry_run=body.dry_run)))
        except (LdapError, HTTPException) as e:
            results.append({"done": False, "error": getattr(e, "message", None) or getattr(e, "detail", str(e)),
                            "missing": [], "conflicts": []})
    return {"results": results}
