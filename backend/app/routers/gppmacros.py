"""Macros that create Group Policy Preferences GPOs.

  drives      - map network drives and printers for users, each mapping optionally only for members of a
                group (GPP item-level targeting), in one user-configuration GPO;
  localadmin  - put domain groups/users into local groups on computers (Administrators, Remote Desktop
                Users, ...) with GPP Local Users and Groups, in one computer-configuration GPO.

Both write the same XML that the Group Policy Management Editor writes, so the result can be opened
and changed in GPMC later, and both work with Samba and Windows DCs.
"""
import datetime as dt
import re
import uuid
from xml.sax.saxutils import quoteattr

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .. import adutil, db, permissions
from ..ldapconn import AD, LdapError
from ..remote import RemoteError
from ..sessions import ad_dep, audit, get as get_session

router = APIRouter(prefix="/api/macros", tags=["macros-gpp"])

LOCAL_GROUPS = [
    {"sid": "S-1-5-32-544", "name": "Administrators", "label": "Administrators"},
    {"sid": "S-1-5-32-555", "name": "Remote Desktop Users", "label": "Remote Desktop Users"},
    {"sid": "S-1-5-32-580", "name": "Remote Management Users", "label": "Remote Management Users (WinRM / PowerShell remoting)"},
    {"sid": "S-1-5-32-573", "name": "Event Log Readers", "label": "Event Log Readers"},
    {"sid": "S-1-5-32-559", "name": "Performance Log Users", "label": "Performance Log Users"},
    {"sid": "S-1-5-32-551", "name": "Backup Operators", "label": "Backup Operators"},
    {"sid": "S-1-5-32-556", "name": "Network Configuration Operators", "label": "Network Configuration Operators"},
]
LOCAL_BY_SID = {g["sid"]: g for g in LOCAL_GROUPS}
UNC_RE = re.compile(r"^\\\\[^\\/:*?\"<>|]+\\[^\\/:*?\"<>|]+(\\[^\\/:*?\"<>|]+)*\\?$")


# ------------------------------------------------------------------ shared: build a GPO
def _a(v) -> str:
    return quoteattr("" if v is None else str(v))


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _uid() -> str:
    return "{" + str(uuid.uuid4()).upper() + "}"


def gpo_name_taken(ad: AD, name: str) -> bool:
    return any((adutil.first(g, "displayName", "") or "").lower() == name.lower()
               for g in ad.search("CN=Policies,CN=System," + ad.base, "(objectClass=groupPolicyContainer)",
                                  attrs=["displayName"], scope="one"))


def build_gpo(ad: AD, *, name: str, files: list[dict], link_to: list[str], filter_group: str = "",
              disable: str = "", audit_action: str, audit_extra: dict) -> dict:
    """Create a GPO, write its files ({path, content, encoding, label}), optionally filter it to a group,
    disable the unused half (user|computer), link it and copy it to every Samba DC."""
    from . import gpo as gpomod
    from .swdeploy import _filter_to_group, _refresh_sysvol_acl
    from .sysvolsync import push_everywhere
    if gpo_name_taken(ad, name):
        raise HTTPException(409, f"A GPO named â€œ{name}â€ already exists")
    if link_to:
        permissions.require(ad.session, "gpo.link")
    steps, warnings = [], []

    def step(label, ok=True, detail=""):
        steps.append({"label": label, "ok": ok, "detail": detail})

    created = gpomod.create_gpo(gpomod.CreateIn(name=name), ad)
    guid = created["guid"]
    warnings += created.get("warnings") or []
    step(f"Created GPO â€œ{name}â€", True, guid)
    try:
        for f in files:
            r = gpomod.save_gpo_file(gpomod.FileIn(guid=guid, path=f["path"], content=f["content"],
                                                   encoding=f.get("encoding", "utf-8")), ad)
            warnings += r.get("warnings") or []
            step(f["label"], True, f["path"].replace("/", "\\"))
        if disable in ("user", "computer"):
            try:
                gpomod.gpo_status(gpomod.StatusIn(guid=guid, user_enabled=disable != "user",
                                                  computer_enabled=disable != "computer"), ad)
                step(f"Turned off the unused {disable} settings (faster processing)", True)
            except (HTTPException, LdapError, TypeError) as e:  # cosmetic; never fatal
                warnings.append(f"Couldn't turn off the {disable} half: {getattr(e, 'detail', None) or e}")
        if filter_group:
            _filter_to_group(ad, guid, filter_group)
            w = _refresh_sysvol_acl(ad, guid)
            if w:
                warnings.append(w)
            step(f"Security filtering: only {adutil.rdn_value(filter_group)}", True)
        for c in link_to:
            try:
                gpomod.link(gpomod.LinkIn(container=c, gpo_dn=gpomod._gpo_dn(ad, guid)), ad)
                step(f"Linked to {adutil.rdn_value(c)}", True)
            except (HTTPException, LdapError) as e:
                step(f"Link to {adutil.rdn_value(c)}", False, getattr(e, "detail", None) or getattr(e, "message", str(e)))
        p = push_everywhere(ad, [guid])
        if p.get("error"):
            step("Copy to the other DCs", False, p["error"])
        elif p["targets"]:
            bad = [x for x in p["results"] if not x["ok"]]
            step("Copy to the other DCs", not bad,
                 "Copied to " + ", ".join(sorted({x["host"].split(".")[0] for x in p["results"] if x["ok"]}))
                 + ("; failed: " + "; ".join(f"{x['host']}: {x['error']}" for x in bad) if bad else ""))
    except (HTTPException, LdapError, RemoteError) as e:
        msg = getattr(e, "detail", None) or getattr(e, "message", str(e))
        step("Stopped", False, msg)
        audit(ad, audit_action, name, False, {"guid": guid, "error": msg, **audit_extra})
        return {"ok": False, "guid": guid, "gpo_name": name, "steps": steps, "warnings": warnings,
                "error": f"{msg}. The GPO â€œ{name}â€ was created but is incomplete: fix the problem and delete it, or finish it in Group Policy."}
    audit(ad, audit_action, name, True, {"guid": guid, "links": link_to, "filter": filter_group, **audit_extra})
    db.doc_save("gpp_macros", {"kind": audit_action, "gpo_name": name, "guid": guid, "links": link_to,
                               "filter_group": filter_group, "summary": audit_extra.get("summary", ""),
                               "created": dt.datetime.now(dt.timezone.utc).isoformat(), "by": ad.session.actor,
                               "domain": ad.info["domain"].lower()})
    return {"ok": all(s["ok"] for s in steps), "guid": guid, "gpo_name": name, "steps": steps, "warnings": warnings}


def _principal(ad: AD, dn: str, want_group=False):
    e = ad.get(dn, ["objectSid", "sAMAccountName", "objectClass", "name"])
    if not e:
        raise HTTPException(404, f"Not found: {adutil.rdn_value(dn)}")
    oc = [c.lower() for c in e["attributes"].get("objectClass", [])]
    if want_group and "group" not in oc:
        raise HTTPException(400, f"{adutil.rdn_value(dn)} isn't a group")
    nb = ad.info.get("netbios") or ad.info["domain"].split(".")[0].upper()
    return {"dn": dn, "sid": adutil.first(e, "objectSid", ""), "name": f"{nb}\\{adutil.first(e, 'sAMAccountName', '')}",
            "display": adutil.first(e, "name") or adutil.rdn_value(dn), "group": "group" in oc}


@router.get("/gpp/history")
def history(kind: str = "", ad: AD = Depends(ad_dep)):
    from .gpo import _gpo_dn
    out = []
    for d in db.doc_list("gpp_macros"):
        if d.get("domain") and d["domain"] != ad.info["domain"].lower():
            continue
        if kind and d.get("kind") != kind:
            continue
        d["exists"] = bool(ad.get(_gpo_dn(ad, d["guid"]), ["1.1"]))
        out.append(d)
    return {"items": sorted(out, key=lambda x: x.get("created", ""), reverse=True)}


# ------------------------------------------------------------------ drives and printers
class DriveMap(BaseModel):
    letter: str
    path: str
    label: str = ""
    group: str = ""          # DN: only for members of this group (empty = everyone the GPO applies to)
    reconnect: bool = True


class PrinterMap(BaseModel):
    path: str                # \\printserver\queue
    default: bool = False
    group: str = ""


class DrivesIn(BaseModel):
    gpo_name: str
    drives: list[DriveMap] = []
    printers: list[PrinterMap] = []
    link_to: list[str] = []
    dry_run: bool = False


def _filters(target):
    if not target:
        return ""
    return ("<Filters><FilterGroup bool=\"AND\" not=\"0\" name=" + _a(target["name"]) + " sid=" + _a(target["sid"])
            + " userContext=\"1\" primaryGroup=\"0\" localGroup=\"0\"/></Filters>")


def drives_xml(drives, targets) -> str:
    items = []
    for d, t in zip(drives, targets):
        letter = d.letter.strip().rstrip(":").upper()
        name = f"{letter}:"
        items.append(
            f"<Drive clsid=\"{{935D1B74-9CB8-4e3c-9914-7DD559B7A417}}\" name={_a(name)} status={_a(name)} image=\"2\" "
            f"changed={_a(_now())} uid={_a(_uid())} bypassErrors=\"1\">"
            f"<Properties action=\"U\" thisDrive=\"NOCHANGE\" allDrives=\"NOCHANGE\" userName=\"\" path={_a(d.path.strip())} "
            f"label={_a(d.label.strip())} persistent={_a(1 if d.reconnect else 0)} useLetter=\"1\" letter={_a(letter)}/>"
            f"{_filters(t)}</Drive>")
    return ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Drives clsid=\"{8FDDCC1A-0C3C-43cd-A6B4-71A6DF20DA8C}\">"
            + "".join(items) + "</Drives>")


def printers_xml(printers, targets) -> str:
    items = []
    for p, t in zip(printers, targets):
        name = p.path.strip().rstrip("\\").split("\\")[-1]
        items.append(
            f"<SharedPrinter clsid=\"{{9A5E9697-9095-436d-A0EE-4D128FDFBCE5}}\" name={_a(name)} status={_a(name)} image=\"2\" "
            f"changed={_a(_now())} uid={_a(_uid())} bypassErrors=\"1\">"
            f"<Properties action=\"U\" comment=\"\" path={_a(p.path.strip())} location=\"\" default={_a(1 if p.default else 0)} "
            f"skipLocal=\"0\" deleteAll=\"0\" persistent=\"0\" deleteMaps=\"0\" port=\"\"/>"
            f"{_filters(t)}</SharedPrinter>")
    return ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Printers clsid=\"{1F577D12-3D1B-471e-A1B7-060317597B9C}\">"
            + "".join(items) + "</Printers>")


def _validate_drives(b: DrivesIn):
    errs = []
    if not b.gpo_name.strip():
        errs.append("Name the GPO")
    if not b.drives and not b.printers:
        errs.append("Add at least one drive or printer")
    seen = {}
    for d in b.drives:
        letter = d.letter.strip().rstrip(":").upper()
        if not re.match(r"^[D-Z]$", letter):
            errs.append(f"Drive letter {d.letter or '(empty)'}: use D to Z")
        if not UNC_RE.match(d.path.strip()):
            errs.append(f"{letter or '?'}: the path must look like \\\\server\\share or \\\\server\\share\\folder")
        key = (letter, d.group.lower())
        if key in seen:
            errs.append(f"{letter}: mapped twice for the same people")
        seen[key] = 1
        if re.search(r"[<>\"]", d.label):
            errs.append(f"{letter}: the label can't contain < > or \"")
    for p in b.printers:
        if not re.match(r"^\\\\[^\\]+\\[^\\]+$", p.path.strip()):
            errs.append(f"Printer {p.path or '(empty)'}: the path must look like \\\\printserver\\PrinterShareName")
    if sum(1 for p in b.printers if p.default and not p.group) > 1:
        errs.append("Only one printer can be the default for everyone")
    return errs


@router.post("/drives/deploy")
def deploy_drives(b: DrivesIn, ad: AD = Depends(ad_dep)):
    errs = _validate_drives(b)
    if errs:
        raise HTTPException(400, "; ".join(errs))
    cache = {}

    def target(dn):
        if not dn:
            return None
        if dn.lower() not in cache:
            cache[dn.lower()] = _principal(ad, dn, want_group=True)
        return cache[dn.lower()]

    dt_ = [target(d.group) for d in b.drives]
    pt_ = [target(p.group) for p in b.printers]
    who = lambda t: f"members of {t['display']}" if t else "everyone"  # noqa: E731
    plan = [f"Create GPO â€œ{b.gpo_name.strip()}â€ (user settings)"]
    plan += [f"Map {d.letter.strip().rstrip(':').upper()}: to {d.path.strip()}" + (f" (â€œ{d.label}â€)" if d.label else "") + f" for {who(t)}"
             for d, t in zip(b.drives, dt_)]
    plan += [f"Connect printer {p.path.strip()}" + (" as the default" if p.default else "") + f" for {who(t)}"
             for p, t in zip(b.printers, pt_)]
    plan += [f"Link to {adutil.rdn_value(x)}" for x in b.link_to] or ["Not linked yet: link it to the OUs that hold the users"]
    plan.append("Copy the GPO to every Samba DC")
    files = []
    if b.drives:
        files.append({"path": "User/Preferences/Drives/Drives.xml", "content": drives_xml(b.drives, dt_), "label": "Wrote the drive mappings"})
    if b.printers:
        files.append({"path": "User/Preferences/Printers/Printers.xml", "content": printers_xml(b.printers, pt_),
                      "label": "Wrote the printer connections"})
    if b.dry_run:
        return {"plan": plan, "files": files, "gpo_name": b.gpo_name.strip()}
    summary = ", ".join([f"{d.letter.strip().rstrip(':').upper()}: {d.path.strip()}" for d in b.drives]
                        + [p.path.strip() for p in b.printers])
    return build_gpo(ad, name=b.gpo_name.strip(), files=files, link_to=b.link_to, disable="computer",
                     audit_action="macro.drive_map", audit_extra={"summary": summary})


# ------------------------------------------------------------------ local group membership on computers
class LocalRule(BaseModel):
    local_sid: str = "S-1-5-32-544"
    members: list[str] = []          # DNs of domain groups/users


class LocalAdminIn(BaseModel):
    gpo_name: str
    rules: list[LocalRule]
    link_to: list[str] = []
    filter_group: str = ""           # DN of a computer group: only those computers
    dry_run: bool = False


def groups_xml(rules) -> str:
    items = []
    for lg, members in rules:
        name = f"{lg['name']} (built-in)"
        mem = "".join(f"<Member name={_a(m['name'])} action=\"ADD\" sid={_a(m['sid'])}/>" for m in members)
        items.append(
            f"<Group clsid=\"{{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}}\" name={_a(name)} image=\"2\" changed={_a(_now())} uid={_a(_uid())}>"
            f"<Properties action=\"U\" newName=\"\" description=\"\" deleteAllUsers=\"0\" deleteAllGroups=\"0\" removeAccounts=\"0\" "
            f"groupSid={_a(lg['sid'])} groupName={_a(name)}><Members>{mem}</Members></Properties></Group>")
    return ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Groups clsid=\"{3125E937-EB16-4b4c-9934-544FC6D24D26}\">"
            + "".join(items) + "</Groups>")


@router.get("/localadmin/groups")
def local_groups(request: Request):
    get_session(request)
    return {"groups": LOCAL_GROUPS}


@router.post("/localadmin/deploy")
def deploy_localadmin(b: LocalAdminIn, ad: AD = Depends(ad_dep)):
    errs = []
    if not b.gpo_name.strip():
        errs.append("Name the GPO")
    rules = [r for r in b.rules if r.members]
    if not rules:
        errs.append("Choose at least one domain group or user to add")
    for r in rules:
        if r.local_sid not in LOCAL_BY_SID:
            errs.append(f"Unknown local group {r.local_sid}")
    if len({r.local_sid for r in rules}) != len(rules):
        errs.append("Each local group only once; put all its members in one row")
    if errs:
        raise HTTPException(400, "; ".join(errs))
    resolved, risky = [], []
    for r in rules:
        ms = [_principal(ad, dn) for dn in dict.fromkeys(r.members)]
        for m in ms:
            if m["sid"].endswith("-513") or m["sid"].endswith("-515") or m["sid"] in ("S-1-5-11", "S-1-1-0"):
                risky.append(f"{m['display']} in {LOCAL_BY_SID[r.local_sid]['name']}")
        resolved.append((LOCAL_BY_SID[r.local_sid], ms))
    if risky:
        raise HTTPException(400, "That would give everyone in the domain these rights: " + "; ".join(risky)
                            + ". Choose a smaller group.")
    plan = [f"Create GPO â€œ{b.gpo_name.strip()}â€ (computer settings)"]
    for lg, ms in resolved:
        plan.append(f"Add {', '.join(m['name'] for m in ms)} to the local {lg['name']} group (existing members stay)")
    if b.filter_group:
        plan.append(f"Applies only to computers in {adutil.rdn_value(b.filter_group)} (security filtering)")
    plan += [f"Link to {adutil.rdn_value(x)}" for x in b.link_to] or ["Not linked yet: link it to the OUs that hold the computers"]
    plan.append("Copy the GPO to every Samba DC")
    files = [{"path": "Machine/Preferences/Groups/Groups.xml", "content": groups_xml(resolved), "label": "Wrote the local group members"}]
    if b.dry_run:
        dcs = [x for x in b.link_to if x.lower().startswith("ou=domain controllers,")]
        return {"plan": plan, "files": files, "gpo_name": b.gpo_name.strip(),
                "warnings": ["Domain controllers have no local groups: linking this to the Domain Controllers OU changes the domain's built-in groups."] if dcs else []}
    summary = "; ".join(f"{lg['name']}: {', '.join(m['name'] for m in ms)}" for lg, ms in resolved)
    return build_gpo(ad, name=b.gpo_name.strip(), files=files, link_to=b.link_to, filter_group=b.filter_group, disable="user",
                     audit_action="macro.local_groups", audit_extra={"summary": summary})
