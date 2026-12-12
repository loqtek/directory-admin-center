"""Group Policy management.

* Listing, linking, link order/enforce/disable, block inheritance and GPO status use
  LDAP directly (works for Samba and Windows, attributed to the signed-in user).
* Policy contents (Registry.pol, GptTmpl.inf, scripts...) are edited in SYSVOL with proper
  version bumping in both GPT.INI and the GPC object. SYSVOL is reached over SMB as the
  signed-in user (like GPMC), or over SSH as a fallback - see sysvol.py.
* Creating/deleting GPOs uses samba-tool / the GroupPolicy module when SSH is configured,
  otherwise LDAP (GPC object) + SYSVOL (GPT folder) directly.
"""
import posixpath
import re
import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import adutil, gpfiles
from ..ldapconn import AD, LdapError
from ..remote import Remote, RemoteError, samba_tool_cmd
from ..sessions import ad_dep, audit, service_account
from ..sysvol import open_sysvol

router = APIRouter(prefix="/api/gpo", tags=["gpo"])

GUID_RE = re.compile(r"^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$")


def _guid(g: str) -> str:
    if not GUID_RE.match(g or ""):
        raise HTTPException(400, "Invalid GPO GUID")
    return "{" + g.strip("{}").upper() + "}"


def _gpo_dn(ad: AD, guid: str) -> str:
    return f"CN={_guid(guid)},CN=Policies,CN=System,{ad.base}"


def _creds(ad: AD):
    s = ad.session
    if s.kind == "ad":
        return s.upn or s.username, s.password()
    sa = service_account()
    return sa["username"], sa["password"]


def _gpo_row(e):
    flags = int(adutil.first(e, "flags", 0) or 0)
    version = int(adutil.first(e, "versionNumber", 0) or 0)
    return {
        "dn": e["dn"], "guid": adutil.first(e, "name") or adutil.rdn_value(e["dn"]),
        "name": adutil.first(e, "displayName") or adutil.first(e, "name"),
        "path": adutil.first(e, "gPCFileSysPath", ""),
        "user_enabled": not flags & 1, "computer_enabled": not flags & 2,
        "user_version": version >> 16, "computer_version": version & 0xFFFF,
        "machine_extensions": adutil.first(e, "gPCMachineExtensionNames", ""),
        "user_extensions": adutil.first(e, "gPCUserExtensionNames", ""),
        "wmi_filter": adutil.first(e, "gPCWQLFilter", ""),
        "created": adutil.gentime_to_iso(adutil.first(e, "whenCreated", "")),
        "modified": adutil.gentime_to_iso(adutil.first(e, "whenChanged", "")),
    }


def _all_links(ad: AD):
    """All containers with gPLink set (domain, OUs, sites)."""
    rows = ad.search(ad.base, "(gPLink=*)", attrs=["gPLink", "gPOptions", "name"], limit=20000)
    try:
        rows += ad.search("CN=Sites," + ad.info["config_nc"], "(gPLink=*)", attrs=["gPLink", "gPOptions", "name"],
                          scope="one")
    except LdapError:
        pass
    return rows


@router.get("")
def list_gpos(ad: AD = Depends(ad_dep)):
    gpos = [_gpo_row(e) for e in ad.search("CN=Policies,CN=System," + ad.base, "(objectClass=groupPolicyContainer)",
                                           scope="one", limit=10000)]
    by_dn = {g["dn"].lower(): g for g in gpos}
    for g in gpos:
        g["links"] = []
    for c in _all_links(ad):
        for i, link in enumerate(adutil.parse_gplink(adutil.first(c, "gPLink", ""))):
            g = by_dn.get(link["dn"].lower())
            if g:
                g["links"].append({"container": c["dn"], "name": adutil.first(c, "name") or c["dn"],
                                   "enforced": link["enforced"], "disabled": link["disabled"], "order": i + 1})
    gpos.sort(key=lambda g: (g["name"] or "").lower())
    return gpos


@router.get("/links")
def container_links(container: str, ad: AD = Depends(ad_dep)):
    e = ad.get(container, ["gPLink", "gPOptions"])
    if not e:
        raise HTTPException(404, "Container not found")
    links = adutil.parse_gplink(adutil.first(e, "gPLink", ""))
    out = []
    for i, l in enumerate(links):
        g = ad.get(l["dn"], ["displayName", "name"])
        out.append({**l, "order": i + 1, "name": adutil.first(g, "displayName") if g else "(missing GPO)",
                    "guid": adutil.first(g, "name") if g else adutil.rdn_value(l["dn"])})
    return {"links": out, "block_inheritance": adutil.first(e, "gPOptions", "0") == "1"}


class LinkIn(BaseModel):
    container: str
    gpo_dn: str
    enforced: bool = False
    disabled: bool = False
    order: int | None = None  # 1 = highest precedence


def _write_links(ad: AD, container: str, links):
    value = adutil.build_gplink(links)
    ad.modify(container, {"gPLink": ("replace", [value] if value else [])})


@router.post("/link")
def link(body: LinkIn, ad: AD = Depends(ad_dep)):
    e = ad.get(body.container, ["gPLink"])
    if not e:
        raise HTTPException(404, "Container not found")
    old = adutil.parse_gplink(adutil.first(e, "gPLink", ""))
    old_dns = [l["dn"].lower() for l in old]
    links = [l for l in old if l["dn"].lower() != body.gpo_dn.lower()]
    entry = {"dn": body.gpo_dn, "enforced": body.enforced, "disabled": body.disabled}
    if body.order:
        pos = body.order - 1
    elif body.gpo_dn.lower() in old_dns:
        pos = old_dns.index(body.gpo_dn.lower())  # keep position on update
    else:
        pos = len(links)  # new links get the lowest precedence, like GPMC
    links.insert(max(0, min(pos, len(links))), entry)
    _write_links(ad, body.container, links)
    audit(ad, "gpo.link", body.container, True, body.dict())
    return container_links(body.container, ad)


@router.delete("/link")
def unlink(container: str, gpo_dn: str, ad: AD = Depends(ad_dep)):
    e = ad.get(container, ["gPLink"])
    links = [l for l in adutil.parse_gplink(adutil.first(e, "gPLink", "")) if l["dn"].lower() != gpo_dn.lower()]
    _write_links(ad, container, links)
    audit(ad, "gpo.unlink", container, True, {"gpo": gpo_dn})
    return container_links(container, ad)


class BlockIn(BaseModel):
    container: str
    block: bool


@router.post("/block-inheritance")
def block_inheritance(body: BlockIn, ad: AD = Depends(ad_dep)):
    ad.modify(body.container, {"gPOptions": ("replace", ["1" if body.block else "0"])})
    audit(ad, "gpo.block_inheritance", body.container, True, {"block": body.block})
    return {"ok": True}


class StatusIn(BaseModel):
    guid: str
    user_enabled: bool
    computer_enabled: bool


@router.post("/status")
def gpo_status(body: StatusIn, ad: AD = Depends(ad_dep)):
    flags = (0 if body.user_enabled else 1) | (0 if body.computer_enabled else 2)
    ad.modify(_gpo_dn(ad, body.guid), {"flags": ("replace", [str(flags)])})
    audit(ad, "gpo.status", body.guid, True, body.dict())
    return {"ok": True}


class RenameIn(BaseModel):
    guid: str
    name: str


@router.post("/rename")
def rename_gpo(body: RenameIn, ad: AD = Depends(ad_dep)):
    ad.modify(_gpo_dn(ad, body.guid), {"displayName": ("replace", [body.name])})
    audit(ad, "gpo.rename", body.guid, True, {"name": body.name})
    return {"ok": True}


# ------------------------------------------------------------------ create / delete / report
class CreateIn(BaseModel):
    name: str
    link_to: str = ""


def _ssh_enabled(ad: AD) -> bool:
    return bool((ad.dc.get("ssh") or {}).get("enabled"))


def _use_native(ad: AD) -> bool:
    """Use samba-tool / New-GPO over SSH only when the DC is set to SSH, or SMB can't be reached.
    The LDAP + SMB path gives the same result (same GPC object, same SYSVOL ACLs) as the user."""
    from ..sysvol import mode_for, smb_reachable
    if not _ssh_enabled(ad):
        return False
    mode = mode_for(ad.dc)
    if mode == "ssh":
        return True
    if mode == "smb":
        return False
    return not smb_reachable(ad.dc["host"])


GPT_INI_NEW = b"[General]\r\nVersion=0\r\n"


SAMBA_NEW_ITEMS_MSG = (
    "On a Samba DC, new GPOs and new policy files created over SMB by any account other than the "
    "domain's built-in Administrator end up read-only: Samba can only apply the Unix permissions "
    "under SYSVOL as root (that is what 'samba-tool ntacl sysvolreset' does). Editing existing policy "
    "files works. To create this, either enable SSH for this DC in Settings > Domain controllers (the "
    "console then runs sysvolreset for you), sign in as the built-in Administrator, or run "
    "'samba-tool ntacl sysvolreset' on the DC afterwards.")


def _port_open(host: str, port: int, timeout=4) -> bool:
    import socket
    try:
        socket.create_connection((host, port), timeout).close()
        return True
    except OSError:
        return False


def _is_root_mapped(ad: AD) -> bool:
    """On Samba the built-in Administrator (RID 500) is mapped to Unix root."""
    try:
        s = ad.session
        if s.kind == "ad" and s.dn:
            e = ad.get(s.dn, ["objectSid"])
        else:  # local user: the service account does the work
            sa = service_account() or {}
            name = (sa.get("username") or "").split("\\")[-1]
            attr = "userPrincipalName" if "@" in name else "sAMAccountName"
            rows = ad.search(ad.base, f"({attr}={adutil.escape_filter(name)})", attrs=["objectSid"], limit=1)
            e = rows[0] if rows else None
        return bool(e) and str(adutil.first(e, "objectSid", "")).endswith("-500")
    except Exception:
        return False


def _new_items_plan(ad: AD, fs) -> str:
    """How to make newly created SYSVOL items usable: 'ok' (nothing special), 'reset' (run
    sysvolreset over SSH afterwards). Raises 409 when neither is possible (Samba, SMB, non-root)."""
    if ad.dc.get("type") == "windows" or fs.kind != "smb":
        return "ok"
    # Anything created over SMB on Samba gets a restrictive Unix mask (even when root creates it), so
    # other admins can't edit it until sysvolreset runs. Prefer that whenever SSH is reachable.
    ssh = ad.dc.get("ssh") or {}
    if ssh.get("enabled") and _port_open(ssh.get("host") or ad.dc["host"], int(ssh.get("port") or 22)):
        return "reset"
    if _is_root_mapped(ad):
        return "root"  # works, but only root (Administrator) can edit the new items until sysvolreset runs
    raise HTTPException(409, SAMBA_NEW_ITEMS_MSG)


ROOT_ONLY_WARNING = ("Created as the built-in Administrator without SSH: other admins won't be able to edit the new "
                     "files until 'samba-tool ntacl sysvolreset' runs on the DC (enable SSH here to have it done for you).")


def _sysvolreset(ad: AD):
    try:
        with Remote(ad.dc) as r:
            r.check("samba-tool ntacl sysvolreset", timeout=900)
        return None
    except RemoteError as e:
        return f"Created, but 'samba-tool ntacl sysvolreset' failed over SSH: {e.message}"


def _walk_all(fs, rel, depth=0):
    if depth > 8:
        return
    for e in fs.list_dir(rel):
        p = f"{rel}/{e['name']}"
        yield p, e
        if e["dir"]:
            yield from _walk_all(fs, p, depth + 1)


def _stamp_acl(ad: AD, fs, guid: str, recursive: bool):
    """Give the GPO's SYSVOL folder the file-system ACL derived from the GPC object, like GPMC /
    samba-tool do, so security filtering applies to the files and consistency checks pass.
    Samba expects every file and folder of the GPO to carry it (sysvolcheck); Windows only the
    folder, children inherit. Returns a warning string instead of failing the request."""
    if fs.kind != "smb":
        return None  # SSH path: samba-tool ntacl sysvolreset / Windows inheritance handle it
    try:
        from .. import sd as sdmod
        fs_sd = sdmod.serialize(sdmod.dsacl2fsacl(sdmod.parse(ad.get_sd(_gpo_dn(ad, guid), 0x07))))
        g = _guid(guid)
        fs.set_sd(g, fs_sd, True)
        if recursive:
            for p, ent in list(_walk_all(fs, g)):
                fs.set_sd(p, fs_sd, ent["dir"])
        return None
    except Exception as e:
        return f"The GPO's permissions could not be applied to its SYSVOL files: {getattr(e, 'message', e)}"


def _create_direct(ad: AD, name: str):
    """Create a GPO the way GPMC does it: the GPC object in AD, then the GPT folder in SYSVOL."""
    guid = "{" + str(uuid.uuid4()).upper() + "}"
    dom = ad.info["domain"].lower()
    dn = _gpo_dn(ad, guid)
    samba = ad.dc.get("type") != "windows"
    with open_sysvol(ad) as fs:
        plan = _new_items_plan(ad, fs)  # refuse up front rather than leave an uneditable GPO
        ad.add(dn, ["groupPolicyContainer"], {
            "displayName": name, "flags": "0", "versionNumber": "0", "gPCFunctionalityVersion": "2",
            "gPCFileSysPath": f"\\\\{dom}\\SysVol\\{dom}\\Policies\\{guid}"})
        try:
            ad.add(f"CN=User,{dn}", ["container"], {})
            ad.add(f"CN=Machine,{dn}", ["container"], {})
            fs.mkdir(guid)
            warning = None
            if plan in ("ok", "root"):
                # folder ACL first, so everything created below inherits it (Windows / GPMC behaviour)
                warning = _stamp_acl(ad, fs, guid, recursive=False)
            fs.mkdir(f"{guid}/Machine")
            fs.mkdir(f"{guid}/User")
            fs.write(f"{guid}/GPT.INI", GPT_INI_NEW)
            if plan == "reset":
                warning = _sysvolreset(ad)
            elif samba and not warning:
                warning = _stamp_acl(ad, fs, guid, recursive=True) or (ROOT_ONLY_WARNING if plan == "root" else None)
        except Exception:
            try:  # don't leave a half-created GPO behind
                if fs.exists(guid):
                    fs.rmtree(guid)
            except Exception:
                pass
            try:
                ad.delete(dn, recursive=True)
            except Exception:
                pass
            raise
    return guid, warning


@router.post("")
def create_gpo(body: CreateIn, ad: AD = Depends(ad_dep)):
    name = body.name.strip()
    if not name:
        raise HTTPException(400, "Name is required")
    if any(adutil.first(g, "displayName", "").lower() == name.lower()
           for g in ad.search("CN=Policies,CN=System," + ad.base, "(objectClass=groupPolicyContainer)",
                              attrs=["displayName"], scope="one")):
        raise HTTPException(409, f"A GPO named “{name}” already exists")
    method, warning = "ldap+sysvol", None
    try:
        if _use_native(ad):
            method = "native"
            user, pw = _creds(ad)
            with Remote(ad.dc) as r:
                if r.windows:
                    res = r.ps_check(f"(New-GPO -Name '{name.replace(chr(39), chr(39) * 2)}').Id.ToString('B').ToUpper()")
                    guid = res["stdout"].strip()
                else:
                    cmd, stdin = samba_tool_cmd(f"gpo create {_shq(name)} -H ldap://$(hostname -f)", user, pw)
                    res = r.check(cmd, stdin)
                    m = re.search(r"\{[0-9A-Fa-f-]{36}\}", res["stdout"])
                    guid = m.group(0) if m else ""
        else:
            guid, warning = _create_direct(ad, name)
    except HTTPException as e:
        audit(ad, "gpo.create", name, False, {"error": e.detail, "method": method})
        raise
    except (RemoteError, LdapError) as e:
        audit(ad, "gpo.create", name, False, {"error": e.message, "method": method})
        raise HTTPException(e.status, e.message)
    audit(ad, "gpo.create", name, True, {"guid": guid, "method": method, "warning": warning})
    if body.link_to and guid:
        link(LinkIn(container=body.link_to, gpo_dn=_gpo_dn(ad, guid)), ad)
    warnings = [warning] if warning else []
    if guid:
        from .sysvolsync import after_gpo_change
        w = after_gpo_change(ad, guid)
        if w:
            warnings.append(w)
    return {"guid": guid, "method": method, "warnings": warnings}


@router.delete("")
def delete_gpo(guid: str, ad: AD = Depends(ad_dep)):
    g = _guid(guid)
    # remove links first so no container references a deleted GPO
    gdn = _gpo_dn(ad, g)
    for c in _all_links(ad):
        links = adutil.parse_gplink(adutil.first(c, "gPLink", ""))
        if any(l["dn"].lower() == gdn.lower() for l in links):
            _write_links(ad, c["dn"], [l for l in links if l["dn"].lower() != gdn.lower()])
    method = "ldap+sysvol"
    try:
        if _use_native(ad):
            method = "native"
            user, pw = _creds(ad)
            with Remote(ad.dc) as r:
                if r.windows:
                    r.ps_check(f"Remove-GPO -Guid '{g.strip('{}')}' -Confirm:$false")
                else:
                    cmd, stdin = samba_tool_cmd(f"gpo del {_shq(g)} -H ldap://$(hostname -f)", user, pw)
                    r.check(cmd, stdin)
        else:
            with open_sysvol(ad) as fs:
                if fs.exists(g):
                    fs.rmtree(g)
            if ad.get(gdn, ["1.1"]):
                ad.delete(gdn, recursive=True)
    except (RemoteError, LdapError) as e:
        audit(ad, "gpo.delete", g, False, {"error": e.message, "method": method})
        raise HTTPException(e.status, e.message)
    audit(ad, "gpo.delete", g, True, {"method": method})
    warnings = []
    if ad.dc.get("type") != "windows":  # Samba doesn't replicate SYSVOL: remove the folder on the other DCs too
        from .sysvolsync import push_everywhere
        p = push_everywhere(ad, [], [g])
        bad = [x for x in p.get("results", []) if not x["ok"]]
        if p.get("error") or bad:
            warnings.append("The GPO's folder may remain on other DCs: " + (p.get("error") or "; ".join(f"{x['host']}: {x['error']}" for x in bad))
                            + ". Group Policy > SYSVOL consistency lists leftovers.")
    return {"ok": True, "warnings": warnings}


TEXT_EXT = (".inf", ".ini", ".xml", ".cmtx", ".txt", ".cmd", ".bat", ".ps1", ".vbs", ".adm", ".admx", ".adml", ".csv", ".json")


def _walk(fs, rel, depth=0, out=None):
    out = [] if out is None else out
    if depth > 8 or len(out) > 500:
        return out
    for e in fs.list_dir(rel):
        p = f"{rel}/{e['name']}"
        if e["dir"]:
            _walk(fs, p, depth + 1, out)
        else:
            out.append((p, e))
    return out


def _build_report(ad: AD, g: str) -> str:
    gdn = _gpo_dn(ad, g)
    e = ad.get(gdn, ["displayName", "flags", "versionNumber", "gPCMachineExtensionNames",
                     "gPCUserExtensionNames", "whenCreated", "whenChanged", "gPCWQLFilter"])
    if not e:
        raise HTTPException(404, "GPO not found")
    row = _gpo_row(e)
    links = [c["dn"] for c in _all_links(ad)
             if any(l["dn"].lower() == gdn.lower() for l in adutil.parse_gplink(adutil.first(c, "gPLink", "")))]
    lines = [f"{row['name']}  {g}", "=" * 72,
             f"Computer settings: {'enabled' if row['computer_enabled'] else 'DISABLED'}   "
             f"User settings: {'enabled' if row['user_enabled'] else 'DISABLED'}",
             f"Created {row['created']}   Modified {row['modified']}",
             "Linked to: " + ("; ".join(links) if links else "(not linked)"), ""]
    with open_sysvol(ad) as fs:
        try:
            gpt_text, _ = _decode_text(fs.read(f"{g}/GPT.INI"))
            sysvol_ver = gpfiles.read_gpt_version(gpt_text or "")
        except RemoteError:
            sysvol_ver = None
        ad_ver = int(adutil.first(e, "versionNumber", 0) or 0)
        lines.append(f"Version  AD: computer {ad_ver & 0xFFFF}, user {ad_ver >> 16}   "
                     + (f"SYSVOL: computer {sysvol_ver & 0xFFFF}, user {sysvol_ver >> 16}" if sysvol_ver is not None
                        else "SYSVOL: GPT.INI missing"))
        if sysvol_ver is not None and sysvol_ver != ad_ver:
            lines.append("  !! AD and SYSVOL versions differ: SYSVOL replication may be incomplete on this DC.")
        lines.append("")
        files = _walk(fs, g)
        for scope, title in (("machine", "COMPUTER CONFIGURATION"), ("user", "USER CONFIGURATION")):
            lines += [title, "-" * 72]
            mine = [(p, ent) for p, ent in files if p.split("/")[1].lower() == scope]
            if not mine:
                lines += ["  (no settings)", ""]
                continue
            for p, ent in mine:
                rel = p.split("/", 1)[1]
                lines.append(f"[{rel}]  ({ent['size']} bytes)")
                low = p.lower()
                try:
                    if low.endswith(".pol"):
                        for it in gpfiles.parse_pol(fs.read(p)):
                            if it.get("value", "").startswith("**del."):
                                lines.append(f"  DELETE {it['key']}\\{it['value'][6:]}")
                            else:
                                lines.append(f"  {it['key']}\\{it.get('value', '')} = {it.get('type')} {it.get('data')}")
                    elif low.endswith(TEXT_EXT) and ent["size"] < 200_000:
                        text, _ = _decode_text(fs.read(p))
                        lines += ["  " + l for l in (text or "(binary)").splitlines()]
                except Exception as ex:  # keep going: a report is best-effort
                    lines.append(f"  (could not read: {ex})")
                lines.append("")
    return "\n".join(lines)


@router.get("/report")
def report(guid: str, ad: AD = Depends(ad_dep)):
    g = _guid(guid)
    try:
        if _ssh_enabled(ad) and ad.dc.get("type") == "windows":
            try:
                with Remote(ad.dc) as r:  # the real GPMC HTML report
                    res = r.ps_check(f"Get-GPOReport -Guid '{g.strip('{}')}' -ReportType Html")
                    return {"format": "html", "content": res["stdout"]}
            except RemoteError:
                pass  # fall back to the report built from SYSVOL
        return {"format": "text", "content": _build_report(ad, g)}
    except RemoteError as e:
        raise HTTPException(e.status, e.message)


# ------------------------------------------------------------------ SYSVOL files
def _safe_rel(path: str) -> str:
    p = (path or "").replace("\\", "/").strip("/")
    norm = posixpath.normpath(p) if p else ""
    if norm.startswith("..") or "/../" in f"/{norm}/" or norm.startswith("/"):
        raise HTTPException(400, "Invalid path")
    return "" if norm == "." else norm


def _in_gpo(guid: str, rel: str) -> str:
    g = _guid(guid)
    return f"{g}/{rel}" if rel else g


@router.get("/files")
def gpo_files(guid: str, path: str = "", ad: AD = Depends(ad_dep)):
    rel = _safe_rel(path)
    try:
        with open_sysvol(ad) as fs:
            return {"path": rel, "entries": fs.list_dir(_in_gpo(guid, rel)), "access": fs.kind}
    except RemoteError as e:
        raise HTTPException(e.status, e.message)


def _decode_text(b: bytes):
    if b.startswith(b"\xff\xfe"):
        return b[2:].decode("utf-16-le"), "utf-16"
    if b.startswith(b"\xef\xbb\xbf"):
        return b[3:].decode("utf-8"), "utf-8-sig"
    try:
        return b.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return None, None


def _encode_text(s: str, enc: str) -> bytes:
    if enc == "utf-16":
        return b"\xff\xfe" + s.encode("utf-16-le")
    if enc == "utf-8-sig":
        return b"\xef\xbb\xbf" + s.encode("utf-8")
    return s.encode("utf-8")


@router.get("/file")
def gpo_file(guid: str, path: str, ad: AD = Depends(ad_dep)):
    rel = _safe_rel(path)
    try:
        with open_sysvol(ad) as fs:
            if rel.lower().endswith(".pol") and not fs.exists(_in_gpo(guid, rel)):
                return {"kind": "pol", "entries": [], "new": True}  # no policy of this scope yet
            data = fs.read(_in_gpo(guid, rel))
    except RemoteError as e:
        raise HTTPException(e.status, e.message)
    if rel.lower().endswith(".pol"):
        return {"kind": "pol", "entries": gpfiles.parse_pol(data)}
    text, enc = _decode_text(data)
    if text is None:
        return {"kind": "binary", "size": len(data)}
    return {"kind": "text", "encoding": enc, "content": text}


class FileIn(BaseModel):
    guid: str
    path: str
    content: str = ""
    encoding: str = "utf-8"
    entries: list | None = None  # for .pol files


def _bump(ad: AD, fs, guid: str, rel: str):
    """Increment version in GPT.INI and on the GPC, and register the CSE if known."""
    scope = "user" if rel.lower().startswith("user/") else "machine"
    gpt_rel = _in_gpo(guid, "GPT.INI")
    try:
        raw = fs.read(gpt_rel)
    except RemoteError:
        raw = GPT_INI_NEW
    text, enc = _decode_text(raw)
    gdn = _gpo_dn(ad, guid)
    e = ad.get(gdn, ["versionNumber", "gPCMachineExtensionNames", "gPCUserExtensionNames"])
    ldap_ver = int(adutil.first(e, "versionNumber", 0) or 0)
    version = gpfiles.bump_version(max(gpfiles.read_gpt_version(text or ""), ldap_ver), scope)
    fs.write(gpt_rel, _encode_text(gpfiles.write_gpt_version(text or "[General]\r\n", version), enc or "utf-8"))
    changes = {"versionNumber": ("replace", [str(version)])}
    known = gpfiles.KNOWN_FILES.get(rel.lower())
    if known:
        sc, cse, tool = known
        attr = "gPCMachineExtensionNames" if sc == "machine" else "gPCUserExtensionNames"
        value = gpfiles.merge_extension(adutil.first(e, attr, ""), cse, tool)
        if "/preferences/" in rel.lower():
            value = gpfiles.merge_extension(value, gpfiles.CSE_NULL, tool)  # what GPMC writes for preferences
        changes[attr] = ("replace", [value])
    ad.modify(gdn, changes)
    return version


@router.put("/file")
def save_gpo_file(body: FileIn, ad: AD = Depends(ad_dep)):
    rel = _safe_rel(body.path)
    if not rel or rel.lower() == "gpt.ini":
        raise HTTPException(400, "Edit a policy file, not GPT.INI (versions are managed automatically)")
    data = (gpfiles.build_pol(body.entries) if rel.lower().endswith(".pol") and body.entries is not None
            else _encode_text(body.content, body.encoding))
    access = None
    try:
        with open_sysvol(ad) as fs:
            access = fs.kind
            target = _in_gpo(body.guid, rel)
            existed = fs.exists(target)
            plan = "ok" if existed else _new_items_plan(ad, fs)
            if plan == "reset":
                # Each new folder must get its Unix permissions (sysvolreset) before anything can be
                # created inside it, so create missing folders one level at a time.
                parts = target.split("/")[:-1]
                for i in range(2, len(parts) + 1):
                    level = "/".join(parts[:i])
                    if not fs.exists(level):
                        fs.mkdir(level)
                        err = _sysvolreset(ad)
                        if err:
                            raise RemoteError(err, 502)
            fs.write(target, data, mkdirs=not existed)
            version = _bump(ad, fs, body.guid, rel)
            warning = None
            if plan == "reset":
                warning = _sysvolreset(ad)
            elif not existed and ad.dc.get("type") != "windows":
                # Samba wants the GPO's ACL on every file (sysvolcheck); new files only inherited it
                warning = _stamp_acl(ad, fs, body.guid, recursive=True) or (ROOT_ONLY_WARNING if plan == "root" else None)
    except (RemoteError, LdapError) as e:
        msg = e.message
        if e.status == 403 and access == "smb" and ad.dc.get("type") != "windows":
            msg += (". If this GPO or file was created over SMB by an account other than the built-in "
                    "Administrator, run 'samba-tool ntacl sysvolreset' on the DC (or enable SSH for it here).")
        audit(ad, "gpo.file_save", f"{body.guid}/{rel}", False, {"error": msg, "access": access})
        raise HTTPException(e.status, msg)
    audit(ad, "gpo.file_save", f"{body.guid}/{rel}", True, {"version": version, "access": access, "warning": warning})
    from .sysvolsync import after_gpo_change
    w2 = after_gpo_change(ad, body.guid)
    return {"ok": True, "version": version, "access": access, "warnings": [x for x in (warning, w2) if x]}


def _shq(s: str) -> str:
    import shlex
    return shlex.quote(s)
