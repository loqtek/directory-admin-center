"""Configuration snapshots: create, list, download/upload, compare, restore."""
import base64

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel

from .. import snapshot as snapmod
from ..ldapconn import AD
from .. import permissions
from ..sessions import ad_dep, audit

router = APIRouter(prefix="/api/snapshots", tags=["snapshots"])


def _load(sid: str) -> dict:
    try:
        return snapmod.load(sid)
    except (ValueError, FileNotFoundError):
        raise HTTPException(404, "Snapshot not found")
    except Exception as e:  # noqa: BLE001 - e.g. APP_SECRET_KEY changed
        raise HTTPException(500, f"Snapshot can't be read (was APP_SECRET_KEY changed?): {e}")


@router.get("")
def list_snapshots(ad: AD = Depends(ad_dep)):
    return {"snapshots": snapmod.list_meta(), "categories": snapmod.CATEGORIES}


class CreateIn(BaseModel):
    note: str = ""
    categories: list[str] = snapmod.CATEGORIES
    scope: str = ""  # an OU DN to limit directory objects; empty = whole domain


@router.post("")
def create(body: CreateIn, ad: AD = Depends(ad_dep)):
    snap = snapmod.capture(ad, body.categories, body.scope or None, True, body.note.strip(), ad.session.actor)
    meta = snapmod.save(snap)
    audit(ad, "snapshot.create", meta["id"], True, {"counts": meta["counts"], "note": meta["note"]})
    return meta


@router.get("/{sid}/download")
def download(sid: str, ad: AD = Depends(ad_dep)):
    permissions.require(ad.session, "snapshots.restore")
    try:
        data = snapmod.export_bytes(sid)
    except (ValueError, FileNotFoundError):
        raise HTTPException(404, "Snapshot not found")
    audit(ad, "snapshot.download", sid, True)
    return Response(data, media_type="application/gzip",
                    headers={"Content-Disposition": f'attachment; filename="adac-snapshot-{sid}.json.gz"'})


class UploadIn(BaseModel):
    data: str  # base64 of a .json.gz (or .json) snapshot file


@router.post("/upload")
def upload(body: UploadIn, ad: AD = Depends(ad_dep)):
    permissions.require(ad.session, "snapshots.restore")
    try:
        raw = base64.b64decode(body.data.split("base64:", 1)[-1])
        meta = snapmod.import_bytes(raw)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(ad, "snapshot.upload", meta["id"], True, {"domain": meta["domain"]})
    return meta


@router.delete("/{sid}")
def remove(sid: str, ad: AD = Depends(ad_dep)):
    permissions.require(ad.session, "snapshots.restore")
    try:
        snapmod.delete(sid)
    except ValueError:
        raise HTTPException(404, "Snapshot not found")
    audit(ad, "snapshot.delete", sid, True)
    return {"ok": True}


def _live_like(ad: AD, snap: dict) -> dict:
    scope = snapmod._translate(snap.get("scope") or snap["base"], snap["base"], ad.base)
    return snapmod.capture(ad, snap["categories"], scope, sysvol_content=False)


@router.get("/{sid}/diff")
def compare(sid: str, against: str = "live", ad: AD = Depends(ad_dep)):
    old = _load(sid)
    new = _live_like(ad, old) if against == "live" else _load(against)
    d = snapmod.diff(old, new)
    d.update({"snapshot": {"id": sid, "created": old["created"], "domain": old["domain"]},
              "against": against, "against_domain": new["domain"]})
    return d


class RestoreIn(BaseModel):
    selected: list[str] | None = None  # step ids; None = return the plan only
    apply: bool = False


@router.post("/{sid}/restore")
def restore(sid: str, body: RestoreIn, ad: AD = Depends(ad_dep)):
    permissions.require(ad.session, "snapshots.restore")
    snap = _load(sid)
    live = _live_like(ad, snap)
    d = snapmod.diff(snap, live)
    steps = snapmod.plan(snap, live, d)
    info = {"same_domain": d["same_domain"], "snapshot_domain": snap["domain"], "live_domain": ad.info["domain"],
            "warnings": ([] if d["same_domain"] else [
                f"The snapshot is from {snap['domain']} and this is {ad.info['domain']}: objects are matched by their "
                "location (DN), anything restored is created new (new SIDs), and permissions are not restored."])}
    if not body.apply:
        return {**info, "steps": steps, "summary": d["summary"]}
    wanted = set(body.selected or [])
    chosen = [s for s in steps if s["id"] in wanted]
    if not chosen:
        raise HTTPException(400, "Select at least one step to restore")
    r = snapmod.Restorer(ad, snap, live, d)
    results = r.run(chosen)
    ok = all(x["ok"] for x in results)
    audit(ad, "snapshot.restore", sid, ok, {"steps": len(chosen), "failed": [x["label"] for x in results if not x["ok"]][:20],
                                            "recreated_users": [p["dn"] for p in r.passwords]})
    return {**info, "ok": ok, "results": results, "passwords": r.passwords}
