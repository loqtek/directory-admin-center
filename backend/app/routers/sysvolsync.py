"""SYSVOL consistency: compare every DC's copy of the Group Policy files and NETLOGON scripts,
and mirror them from a reference DC.

Why: Samba does not replicate SYSVOL between DCs (Windows uses DFS-R). A GPO edited on one
Samba DC never reaches the others unless something copies it, so clients authenticating
against another DC get stale or missing policies.

Everything runs over SMB as the signed-in user (\\\\<dc>\\SYSVOL\\<domain>). The reference is the
PDC emulator by default (the DC GPMC edits and the usual rsync source on Samba).
"""
import datetime as dt
import hashlib
import re
import socket
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import adutil
from ..ldapconn import AD
from ..remote import Remote, RemoteError
from ..sessions import ad_dep, audit
from ..sysvol import SmbSysvol
from .domain import fsmo_holders
from .replication import _dc_record_for, topology

router = APIRouter(prefix="/api/sysvol", tags=["sysvol"])
GUID_DIR = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")


# ------------------------------------------------------------------ scanning
def _walk(fs, base: str, deep: bool, out: dict, rel: str = ""):
    """Tree of `base` (e.g. Policies/{GUID} or scripts) keyed by the lower-cased path relative to it.
    Items keep their real path ('path', from the SYSVOL root) and relative path with case ('rel')."""
    if rel.count("/") > 12 or len(out) > 5000:
        return out
    for e in fs.list_dir(f"{base}/{rel}" if rel else base):
        r = f"{rel}/{e['name']}" if rel else e["name"]
        item = {"path": f"{base}/{r}", "rel": r, "dir": e["dir"]}
        if e["dir"]:
            out[r.lower()] = item
            _walk(fs, base, deep, out, r)
        else:
            item["size"] = e["size"]
            if deep:
                item["sha256"] = hashlib.sha256(fs.read(item["path"])).hexdigest()
            out[r.lower()] = item
    return out


def _fingerprint(tree: dict) -> str:
    h = hashlib.sha256()
    for k in sorted(tree):
        v = tree[k]
        if k == "gpt.ini":
            continue  # GPT.INI is compared through its version number
        h.update(f"{k}|{'d' if v['dir'] else v.get('sha256') or v['size']}\n".encode())
    return h.hexdigest()


def _gpt_version(fs, guid_rel: str):
    from .gpo import _decode_text
    from .. import gpfiles
    for name in ("GPT.INI", "gpt.ini", "Gpt.ini"):
        try:
            text, _ = _decode_text(fs.read(f"{guid_rel}/{name}"))
            return gpfiles.read_gpt_version(text or "")
        except RemoteError:
            continue
    return None


def _scan_dc(ad: AD, host: str, deep: bool) -> dict:
    out = {"host": host, "ok": False, "error": None, "gpos": {}, "scripts": None, "orphans": []}
    try:
        with SmbSysvol(ad, host=host, base="") as fs:
            try:
                policies = [e for e in fs.list_dir("Policies") if e["dir"]]
            except RemoteError as e:
                if e.status != 404:
                    raise
                policies = []  # e.g. a Samba DC joined without copying SYSVOL: every GPO is missing here
                out["policies_missing"] = True
            for e in policies:
                name = e["name"]
                if not GUID_DIR.match(name):
                    continue
                rel = f"Policies/{name}"
                tree = _walk(fs, rel, deep, {})
                out["gpos"][name.upper()] = {"folder": name, "version": _gpt_version(fs, rel), "tree": tree,
                                             "fingerprint": _fingerprint(tree),
                                             "files": sum(1 for v in tree.values() if not v["dir"])}
            try:
                tree = _walk(fs, "scripts", deep, {})
                out["scripts"] = {"tree": tree, "fingerprint": _fingerprint(tree),
                                  "files": sum(1 for v in tree.values() if not v["dir"])}
            except RemoteError as e:
                if e.status != 404:
                    raise
                out["scripts"] = {"tree": {}, "fingerprint": _fingerprint({}), "files": 0}
        out["ok"] = True
    except RemoteError as e:
        out["error"] = e.message
    except Exception as e:  # noqa: BLE001 - report anything as this DC's error
        out["error"] = str(e)
    return out


def _diff(ref_tree: dict, tree: dict, limit=40) -> dict:
    only_ref = sorted(k for k in ref_tree if k not in tree)
    only_dc = sorted(k for k in tree if k not in ref_tree)
    changed = sorted(k for k in ref_tree if k in tree and not ref_tree[k]["dir"] and not tree[k]["dir"]
                     and (ref_tree[k].get("sha256") or ref_tree[k]["size"]) != (tree[k].get("sha256") or tree[k]["size"])
                     and k.lower() != "gpt.ini")
    return {"missing": only_ref[:limit], "extra": only_dc[:limit], "changed": changed[:limit],
            "counts": {"missing": len(only_ref), "extra": len(only_dc), "changed": len(changed)}}


def _domain_dcs(ad: AD):
    topo = topology(ad)
    rows = []
    for d in topo["dcs"]:
        if not d["host"]:
            continue
        rec = _dc_record_for(d["host"], ad.dc)
        rows.append({"name": d["name"], "host": d["host"], "site": d["site"], "type": rec.get("type", "samba"),
                     "configured": rec.get("id") is not None, "dc_id": rec.get("id"),
                     "ssh": bool((rec.get("ssh") or {}).get("enabled"))})
    return rows


def _pdc_host(ad: AD) -> str | None:
    try:
        owner = (fsmo_holders(ad).get("pdc") or {}).get("owner_dn") or ""
        server_dn = adutil.parent_dn(owner)  # CN=NTDS Settings,CN=DC1,... -> CN=DC1,...
        e = ad.get(server_dn, ["dNSHostName"])
        return adutil.first(e, "dNSHostName") if e else None
    except Exception:
        return None


@router.get("/status")
def status(deep: bool = False, reference: str = "", ad: AD = Depends(ad_dep)):
    dcs = _domain_dcs(ad)
    if not dcs:
        raise HTTPException(409, "No domain controllers found")
    pdc = _pdc_host(ad)
    ref_host = reference or pdc or ad.dc["host"]
    if ref_host.lower() not in {d["host"].lower() for d in dcs}:
        raise HTTPException(400, f"{ref_host} is not a DC of this domain")
    with ThreadPoolExecutor(max_workers=min(6, len(dcs))) as ex:
        scans = dict(zip([d["host"].lower() for d in dcs], ex.map(lambda d: _scan_dc(ad, d["host"], deep), dcs)))
    ref = scans[ref_host.lower()]

    ad_gpos = {}
    for g in ad.search("CN=Policies,CN=System," + ad.base, "(objectClass=groupPolicyContainer)",
                       attrs=["name", "displayName", "versionNumber"], scope="one"):
        guid = (adutil.first(g, "name") or adutil.rdn_value(g["dn"])).upper()
        ad_gpos[guid] = {"guid": guid, "name": adutil.first(g, "displayName") or guid,
                         "ad_version": int(adutil.first(g, "versionNumber", 0) or 0)}

    rows = []
    for guid, info in sorted(ad_gpos.items(), key=lambda kv: kv[1]["name"].lower()):
        ref_g = ref["gpos"].get(guid) if ref["ok"] else None
        per_dc = []
        for d in dcs:
            sc = scans[d["host"].lower()]
            cell = {"host": d["host"], "dc": d["name"], "is_reference": d["host"].lower() == ref_host.lower()}
            if not sc["ok"]:
                cell.update(state="error", detail=sc["error"])
            elif guid not in sc["gpos"]:
                cell.update(state="missing", detail="The GPO's folder does not exist on this DC")
            else:
                g = sc["gpos"][guid]
                cell.update(version=g["version"], files=g["files"])
                if g["version"] is None:
                    cell.update(state="version", detail="GPT.INI is missing")
                elif g["version"] != info["ad_version"]:
                    cell.update(state="version", detail=f"SYSVOL version {g['version'] & 0xFFFF}/{g['version'] >> 16} "
                                                        f"(computer/user) but AD says {info['ad_version'] & 0xFFFF}/{info['ad_version'] >> 16}")
                elif ref_g and not cell["is_reference"] and g["fingerprint"] != ref_g["fingerprint"]:
                    cell.update(state="differs", detail="Same version as the reference but the files differ",
                                diff=_diff(ref_g["tree"], g["tree"]))
                else:
                    cell.update(state="ok", detail="In sync")
                if cell["state"] in ("version",) and ref_g and not cell["is_reference"]:
                    cell["diff"] = _diff(ref_g["tree"], g["tree"])
            per_dc.append(cell)
        states = {c["state"] for c in per_dc}
        overall = ("error" if states == {"error"} else "missing" if "missing" in states else "version" if "version" in states
                   else "differs" if "differs" in states else "error" if "error" in states else "ok")
        rows.append({**info, "state": overall, "dcs": per_dc})

    orphans = []
    for d in dcs:
        sc = scans[d["host"].lower()]
        for guid, g in (sc["gpos"].items() if sc["ok"] else []):
            if guid not in ad_gpos:
                orphans.append({"guid": guid, "folder": g["folder"], "host": d["host"], "dc": d["name"], "files": g["files"]})

    scripts = []
    ref_s = ref.get("scripts") if ref["ok"] else None
    for d in dcs:
        sc = scans[d["host"].lower()]
        cell = {"host": d["host"], "dc": d["name"], "is_reference": d["host"].lower() == ref_host.lower()}
        if not sc["ok"]:
            cell.update(state="error", detail=sc["error"])
        else:
            cell["files"] = sc["scripts"]["files"]
            if ref_s and not cell["is_reference"] and sc["scripts"]["fingerprint"] != ref_s["fingerprint"]:
                cell.update(state="differs", detail="Different from the reference", diff=_diff(ref_s["tree"], sc["scripts"]["tree"]))
            else:
                cell.update(state="ok", detail="In sync")
        scripts.append(cell)

    bad = [r for r in rows if r["state"] != "ok"]
    unreadable = [d for d in dcs if not scans[d["host"].lower()]["ok"]]
    samba_multi = len(dcs) > 1 and all(d["type"] != "windows" for d in dcs)
    if len(dcs) < 2:
        verdict = {"state": "info", "headline": "Only one domain controller: there is no other copy of SYSVOL to compare."}
    elif bad or any(s["state"] == "differs" for s in scripts) or orphans:
        n = len(bad) + (1 if any(s["state"] == "differs" for s in scripts) else 0)
        verdict = {"state": "error" if bad else "warning",
                   "headline": f"{n} item{'s' if n != 1 else ''} out of sync between domain controllers" if n else "SYSVOL is in sync, with leftovers"}
    elif unreadable:
        verdict = {"state": "warning", "headline": "SYSVOL matches on the DCs that could be read"}
    else:
        verdict = {"state": "success", "headline": f"SYSVOL is identical on all {len(dcs)} domain controllers"}
    for d in dcs:
        d["policies_missing"] = bool(scans[d["host"].lower()].get("policies_missing"))
    return {
        "verdict": verdict, "reference": ref_host, "pdc": pdc, "deep": deep, "dcs": dcs,
        "unreadable": [{"dc": d["name"], "host": d["host"], "error": scans[d["host"].lower()]["error"]} for d in unreadable],
        "gpos": rows, "scripts": scripts, "orphans": orphans,
        "samba_note": samba_multi,
        "checked": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


# ------------------------------------------------------------------ permissions
class ResetIn(BaseModel):
    host: str


@router.post("/reset-permissions")
def reset_permissions(body: ResetIn, ad: AD = Depends(ad_dep)):
    """Run 'samba-tool ntacl sysvolreset' on one DC: re-applies the correct Windows and Unix
    permissions to its whole SYSVOL. Needed after joining a new Samba DC, or after files were
    copied in by hand."""
    rec = _dc_record_for(body.host, ad.dc)
    if rec.get("type") == "windows":
        raise HTTPException(400, "Only for Samba DCs")
    if not rec.get("id") or not (rec.get("ssh") or {}).get("enabled"):
        raise HTTPException(409, f"Needs SSH to {body.host}: add it in Settings > Domain controllers, or run "
                                 "'samba-tool ntacl sysvolreset' on the DC yourself.")
    try:
        _sysvolreset(rec)
    except RemoteError as e:
        audit(ad, "sysvol.reset_permissions", body.host, False, {"error": e.message})
        raise HTTPException(e.status, e.message)
    audit(ad, "sysvol.reset_permissions", body.host, True)
    return {"ok": True}


# ------------------------------------------------------------------ sync
class SyncIn(BaseModel):
    item: str                 # a GPO GUID, or "scripts"
    source: str               # host of the DC to copy from
    targets: list[str]        # hosts to copy to
    delete_extra: bool = True  # remove files on the target that the source doesn't have (mirror)


def _is_root_mapped(ad: AD) -> bool:
    from .gpo import _is_root_mapped as f
    return f(ad)


def _port_open(host, port):
    try:
        socket.create_connection((host, port), 4).close()
        return True
    except OSError:
        return False


def _target_plan(ad: AD, host: str, root_mapped: bool):
    """('ok'|'reset', dc_record) or raise RemoteError explaining why we can't safely write there."""
    rec = _dc_record_for(host, ad.dc)
    if rec.get("type") == "windows":
        raise RemoteError(f"{host} is a Windows DC: SYSVOL is replicated by DFS-R there. Fix DFS-R replication "
                          "instead of copying files by hand (copies would be overwritten or cause conflicts).", 409)
    ssh = rec.get("ssh") or {}
    if rec.get("id") and ssh.get("enabled") and _port_open(ssh.get("host") or host, int(ssh.get("port") or 22)):
        return "reset", rec  # always best on Samba: new items get permissions every admin can use
    if root_mapped:
        return "ok", rec     # works; only root can edit the new items until sysvolreset runs
    return "limited", rec


def _sysvolreset(rec):
    _sysvolreset_strict(rec)


def _sysvolreset_strict(rec):
    with Remote(rec) as r:
        r.check("samba-tool ntacl sysvolreset", timeout=900)


def _sync_one(ad: AD, body: SyncIn, src_rel: str, target: str, src_tree: dict, src_files: dict, root_mapped: bool):
    res = {"host": target, "ok": False, "created_dirs": 0, "written": 0, "unchanged": 0, "deleted": 0, "reset": False, "error": None}

    def _sysvolreset(rec):
        # On a DC still missing other GPOs' folders (e.g. just joined), sysvolreset stops at the first
        # missing one, after fixing everything before it. Not fatal: the reset after the last copy completes it.
        try:
            _sysvolreset_strict(rec)
        except RemoteError as e:
            if "OBJECT_NAME_NOT_FOUND" not in e.message:
                raise
            res["warning"] = ("Other GPOs' folders are still missing on this DC, so its SYSVOL permissions are only "
                              "fully reset once they're copied too.")
    try:
        plan, rec = _target_plan(ad, target, root_mapped)
        with SmbSysvol(ad, host=target, base="") as fs:
            try:
                tgt_tree = _walk(fs, src_rel, True, {})
                exists = True
            except RemoteError as e:
                if e.status != 404:
                    raise
                tgt_tree, exists = {}, False
            new_dirs = ([""] if not exists else []) + sorted(k for k, v in src_tree.items() if v["dir"] and k not in tgt_tree)
            new_files = [k for k, v in src_tree.items() if not v["dir"] and k not in tgt_tree]
            parent = src_rel.rsplit("/", 1)[0] if "/" in src_rel else None
            parent_missing = bool(parent) and not exists and not fs.exists(parent)
            if plan == "limited" and (new_dirs or new_files or parent_missing):
                raise RemoteError(
                    f"{len(new_dirs)} folder(s) and {len(new_files)} file(s) would be created on {target}. On a Samba DC "
                    "only root can give new SYSVOL items the right Unix permissions: sign in as the built-in Administrator, "
                    "or enable SSH for this DC in Settings > Domain controllers (the console then runs sysvolreset).", 409)

            def tpath(k):  # target path, keeping the target's existing case
                if k in tgt_tree:
                    return tgt_tree[k]["path"]
                return f"{src_rel}/{src_tree[k]['rel']}" if k else src_rel

            if parent_missing:  # e.g. the Policies folder itself doesn't exist on this DC yet
                fs.mkdir(parent)
                res["created_dirs"] += 1
                if plan == "reset":
                    _sysvolreset(rec)
                    res["reset"] = True
            # folders, one depth level at a time (with sysvolreset between levels when needed)
            by_depth = {}
            for k in new_dirs:
                by_depth.setdefault(0 if k == "" else k.count("/") + 1, []).append(k)
            for depth in sorted(by_depth):
                for k in by_depth[depth]:
                    fs.mkdir(src_rel if k == "" else tpath(k))
                    res["created_dirs"] += 1
                if plan == "reset":
                    _sysvolreset(rec)
                    res["reset"] = True
            # files
            for k, v in src_tree.items():
                if v["dir"]:
                    continue
                if k in tgt_tree and tgt_tree[k].get("sha256") == v["sha256"]:
                    res["unchanged"] += 1
                    continue
                fs.write(tpath(k), src_files[k])
                res["written"] += 1
            # extras (mirror)
            if body.delete_extra:
                extras = sorted((k for k in tgt_tree if k and k not in src_tree), key=lambda k: -k.count("/"))
                for k in extras:
                    v = tgt_tree[k]
                    try:
                        if v["dir"]:
                            fs.rmtree(v["path"])
                        else:
                            import smbclient
                            smbclient.remove(fs._p(v["path"]), **fs._kw())
                        res["deleted"] += 1
                    except Exception:  # noqa: BLE001 - parent may already be gone
                        pass
            if plan == "reset" and (res["written"] or res["created_dirs"]):
                _sysvolreset(rec)
                res["reset"] = True
        if plan == "ok" and src_rel.lower().startswith("policies/"):
            # give the copy the GPO's own ACL (derived from its AD object), as samba-tool / GPMC do
            from .gpo import _stamp_acl
            with SmbSysvol(ad, host=target) as pfs:
                warn = _stamp_acl(ad, pfs, src_rel.split("/", 1)[1], recursive=True)
            if warn:
                res["warning"] = warn
            elif res["created_dirs"] or res["written"]:
                res["warning"] = ("Copied as the built-in Administrator without SSH to this DC: other admins can't edit "
                                  "the copied files there until its SYSVOL permissions are reset.")
        res["ok"] = True
    except RemoteError as e:
        res["error"] = e.message
    except Exception as e:  # noqa: BLE001
        res["error"] = str(e)
    return res


def _source_host(ad: AD, dcs: dict) -> str | None:
    """The topology host name of the DC this session is bound to (ad.dc['host'] may be an IP or alias)."""
    for h in (ad.info.get("dns_host") or "", ad.dc.get("host") or ""):
        if h and h.lower() in dcs:
            return dcs[h.lower()]["host"]
    return None


def push_everywhere(ad: AD, guids: list[str], deleted: list[str] = ()) -> dict:
    """After the console changed GPOs on the DC it is bound to: mirror those GPO folders to every other
    Samba DC, and remove the folders of deleted GPOs there. Windows DCs are skipped (DFS-R does it).
    Returns {"ok", "targets", "results": [...], "skipped": [...]}; never raises."""
    out = {"ok": True, "targets": [], "results": [], "skipped": []}
    try:
        dcs = {d["host"].lower(): d for d in _domain_dcs(ad)}
    except Exception as e:  # noqa: BLE001
        return {**out, "ok": False, "error": f"Couldn't list the domain controllers: {e}"}
    src = _source_host(ad, dcs)
    if not src:
        return {**out, "ok": False, "error": "Couldn't tell which DC the restore wrote to"}
    targets = [d["host"] for d in dcs.values() if d["host"].lower() != src.lower() and d["type"] != "windows"]
    out["skipped"] = [d["host"] for d in dcs.values() if d["type"] == "windows"]
    out["targets"] = targets
    if not targets:
        return out
    for g in guids:
        try:
            r = sync(SyncIn(item=g, source=src, targets=targets, delete_extra=True), ad)
            out["results"] += [{"item": g, **x} for x in r["results"]]
        except HTTPException as e:
            out["results"].append({"item": g, "host": "*", "ok": False, "error": e.detail})
    for g in deleted:
        name = "{" + g.strip("{}").upper() + "}"
        for t in targets:
            res = {"item": g, "host": t, "ok": False, "deleted": 0, "error": None}
            try:
                with SmbSysvol(ad, host=t, base="") as fs:
                    match = next((e["name"] for e in fs.list_dir("Policies") if e["dir"] and e["name"].upper() == name), None)
                    if match:
                        fs.rmtree(f"Policies/{match}")
                        res["deleted"] = 1
                res["ok"] = True
            except RemoteError as e:
                res["error"] = e.message if e.status != 404 else None
                res["ok"] = e.status == 404
            except Exception as e:  # noqa: BLE001
                res["error"] = str(e)
            out["results"].append(res)
    out["ok"] = all(r["ok"] for r in out["results"])
    return out


def after_gpo_change(ad: AD, guid: str, deleted: bool = False) -> str | None:
    """Called after the console changed a GPO's files on the DC it is bound to. With DC-side SYSVOL
    replication set up, the other DCs pull from the PDC emulator, so a change made on any other DC must
    reach the PDC first or the next pull would undo it. Returns a warning, or None."""
    from .sysvolrepl import configured
    if ad.dc.get("type") == "windows" or not configured():
        return None
    try:
        dcs = {d["host"].lower(): d for d in _domain_dcs(ad)}
        src, pdc = _source_host(ad, dcs), _pdc_host(ad)
        if not src or not pdc or src.lower() == pdc.lower():
            return None
        g = "{" + guid.strip("{}").upper() + "}"
        if deleted:
            with SmbSysvol(ad, host=pdc, base="") as fs:
                match = next((e["name"] for e in fs.list_dir("Policies") if e["dir"] and e["name"].upper() == g), None)
                if match:
                    fs.rmtree(f"Policies/{match}")
            return None
        r = sync(SyncIn(item=g, source=src, targets=[pdc], delete_extra=True), ad)
        bad = [x for x in r["results"] if not x["ok"]]
        if bad:
            return (f"Saved on {src}, but copying it to the PDC emulator ({pdc}) failed: {bad[0]['error']}. "
                    "The other DCs pull SYSVOL from the PDC, so copy it in Group Policy > SYSVOL consistency.")
    except HTTPException as e:
        return f"Couldn't copy the change to the PDC emulator: {e.detail}"
    except Exception as e:  # noqa: BLE001
        return f"Couldn't copy the change to the PDC emulator: {getattr(e, 'message', e)}"
    return None


@router.post("/sync")
def sync(body: SyncIn, ad: AD = Depends(ad_dep)):
    item = body.item.strip()
    if item.lower() == "scripts":
        src_rel = "scripts"
    else:
        g = "{" + item.strip("{}").upper() + "}"
        if not GUID_DIR.match(g):
            raise HTTPException(400, "item must be a GPO GUID or 'scripts'")
        src_rel = None
    dcs = {d["host"].lower(): d for d in _domain_dcs(ad)}
    for h in [body.source] + body.targets:
        if h.lower() not in dcs:
            raise HTTPException(400, f"{h} is not a DC of this domain")
    targets = [t for t in body.targets if t.lower() != body.source.lower()]
    if not targets:
        raise HTTPException(400, "Choose at least one target DC other than the source")
    root_mapped = _is_root_mapped(ad)
    try:
        with SmbSysvol(ad, host=body.source, base="") as src:
            if src_rel is None:  # find the folder's real case on the source
                match = next((e["name"] for e in src.list_dir("Policies") if e["dir"] and e["name"].upper() == g), None)
                if not match:
                    raise HTTPException(404, f"{g} does not exist on {body.source}")
                src_rel = f"Policies/{match}"
            src_tree = _walk(src, src_rel, True, {})
            src_files = {k: src.read(v["path"]) for k, v in src_tree.items() if not v["dir"]}
    except RemoteError as e:
        raise HTTPException(e.status, f"Reading the source failed: {e.message}")
    with ThreadPoolExecutor(max_workers=min(4, len(targets))) as ex:
        results = list(ex.map(lambda t: _sync_one(ad, body, src_rel, t, src_tree, src_files, root_mapped), targets))
    ok = all(r["ok"] for r in results)
    audit(ad, "sysvol.sync", src_rel, ok, {"source": body.source, "results": results, "delete_extra": body.delete_extra})
    return {"ok": ok, "item": src_rel, "source": body.source, "results": results,
            "files": sum(1 for v in src_tree.values() if not v["dir"])}
