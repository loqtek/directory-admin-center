"""Full DC backups (disaster recovery) and the backup / snapshot scheduler.

Samba: 'samba-tool domain backup offline' on a DC over SSH (runs as root locally, needs no AD
credentials, safe on a running DC). The archive contains the whole directory including password
hashes and Kerberos keys, so it is streamed into the data volume and encrypted at rest
(AES-256-GCM, key derived from APP_SECRET_KEY); downloads are decrypted on the fly.
Restoring it builds a new DC for the same domain: disaster recovery, not an undo button (use
configuration snapshots for that).
"""
import base64
import datetime as dt
import hashlib
import json
import logging
import os
import re
import secrets
import shlex
import struct
import threading
import time
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from .. import config, crypto, db, dcstore
from ..ldapconn import AD, connect
from ..remote import Remote, RemoteError
from .. import permissions
from ..sessions import ad_dep, audit, service_account

log = logging.getLogger("app.backup")
router = APIRouter(prefix="/api/dcbackups", tags=["backup"])
BACKUP_DIR = os.path.join(config.DATA_DIR, "backups")
MAGIC = b"ADACENC1"
CHUNK = 1 << 20
DEFAULTS = {"enabled": False, "dc_id": None, "time": "02:30", "keep": 7,
            "snapshot_enabled": False, "snapshot_keep": 14, "last_backup": None, "last_snapshot": None, "last_error": None}
_run_lock = threading.Lock()


# ------------------------------------------------------------------ encryption at rest (streaming)
def _key() -> bytes:
    raw = base64.urlsafe_b64decode(crypto._load_at_rest_key())
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"adac-backup", info=b"dc-backup-v1").derive(raw)


def _encrypt_stream(chunks, out_path):
    aes, h, size = AESGCM(_key()), hashlib.sha256(), 0
    with open(out_path, "wb") as f:
        os.chmod(out_path, 0o600)
        f.write(MAGIC)
        for i, chunk in enumerate(chunks):
            h.update(chunk)
            size += len(chunk)
            nonce = secrets.token_bytes(12)
            ct = aes.encrypt(nonce, chunk, struct.pack(">Q", i))  # chunk index as AAD: no reordering
            f.write(struct.pack(">I", len(ct)) + nonce + ct)
    return size, h.hexdigest()


def _decrypt_stream(path):
    aes = AESGCM(_key())
    with open(path, "rb") as f:
        if f.read(len(MAGIC)) != MAGIC:
            raise ValueError("not an encrypted backup")
        i = 0
        while True:
            hdr = f.read(4)
            if not hdr:
                return
            n = struct.unpack(">I", hdr)[0]
            nonce = f.read(12)
            yield aes.decrypt(nonce, f.read(n), struct.pack(">Q", i))
            i += 1


# ------------------------------------------------------------------ settings / listing
def get_settings() -> dict:
    s = dict(DEFAULTS)
    s.update(db.get_setting("dc_backup", {}) or {})
    return s


def _save_settings(s):
    db.set_setting("dc_backup", s)


def list_backups():
    if not os.path.isdir(BACKUP_DIR):
        return []
    out = []
    for n in os.listdir(BACKUP_DIR):
        if n.endswith(".meta.json"):
            try:
                with open(os.path.join(BACKUP_DIR, n)) as f:
                    out.append(json.load(f))
            except (OSError, ValueError):
                pass
    return sorted(out, key=lambda m: m["created"], reverse=True)


def _paths(bid):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{6,120}", bid or ""):
        raise HTTPException(400, "bad backup id")
    return os.path.join(BACKUP_DIR, bid + ".enc"), os.path.join(BACKUP_DIR, bid + ".meta.json")


def _prune(keep: int):
    for m in [m for m in list_backups() if m.get("scheduled")][keep:]:
        for p in _paths(m["id"]):
            if os.path.exists(p):
                os.remove(p)


# ------------------------------------------------------------------ running a backup
def run_backup(dc: dict, actor: str, scheduled=False) -> dict:
    if dc.get("type") == "windows":
        raise RemoteError("Automatic backups of Windows DCs aren't supported here: use Windows Server Backup "
                          "(wbadmin start systemstatebackup) on the DC.", 400)
    if not dc["ssh"].get("enabled"):
        raise RemoteError(f"SSH is not configured for {dc['name']} (Settings > Domain controllers).", 409)
    os.makedirs(BACKUP_DIR, exist_ok=True)
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    remote_dir = f"/var/tmp/adac-backup-{ts}-{secrets.token_hex(3)}"
    bid = f"{re.sub(r'[^A-Za-z0-9]', '', dc['name']) or 'dc'}-{ts}"
    enc_path, meta_path = _paths(bid)
    t0 = time.time()
    with Remote(dc) as r:
        r.require_root("A DC backup (it reads the whole AD database, password hashes included)")
        try:
            res = r.run(f"mkdir -p {shlex.quote(remote_dir)} && chmod 700 {shlex.quote(remote_dir)} && "
                        f"samba-tool domain backup offline --targetdir={shlex.quote(remote_dir)} 2>&1; "
                        f"ls -1 {shlex.quote(remote_dir)}/*.tar.bz2 2>/dev/null | head -1; samba --version", timeout=1800)
            lines = [l for l in (res["stdout"] or "").splitlines() if l.strip()]
            archive = next((l for l in lines if l.endswith(".tar.bz2")), None)
            version = next((l for l in lines if l.lower().startswith("version")), "")
            if not archive:
                raise RemoteError("samba-tool did not produce a backup: " + "\n".join(lines[-8:]), 502)
            # stream it back (sudo-aware) and encrypt on the way in
            prefix = "sudo -n " if dc["ssh"].get("sudo") and dc["ssh"].get("username") != "root" else ""
            chan = r.client.get_transport().open_session()
            chan.exec_command(f"{prefix}cat {shlex.quote(archive)}")

            def chunks():
                while True:
                    data = chan.recv(CHUNK)
                    if not data:
                        break
                    yield data
            size, sha = _encrypt_stream(chunks(), enc_path)
            if chan.recv_exit_status() != 0 or size == 0:
                raise RemoteError("Copying the backup from the DC failed", 502)
        finally:
            try:
                r.run(f"rm -rf {shlex.quote(remote_dir)}", timeout=120)
            except RemoteError:
                pass
    meta = {"id": bid, "created": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "dc": dc["name"],
            "host": dc["host"], "domain": dc.get("domain"), "size": size, "sha256": sha, "file": os.path.basename(archive),
            "samba_version": version, "by": actor, "scheduled": scheduled, "seconds": round(time.time() - t0, 1)}
    with open(meta_path, "w") as f:
        json.dump(meta, f)
    return meta


# ------------------------------------------------------------------ API
@router.get("")
def overview(ad: AD = Depends(ad_dep)):
    s = get_settings()
    dcs = [{"id": d["id"], "name": d["name"], "host": d["host"], "domain": d["domain"], "type": d.get("type"),
            "ssh": bool(d["ssh"].get("enabled"))} for d in dcstore.list_dcs()]
    return {"settings": s, "backups": list_backups(), "dcs": dcs, "service_account": bool(service_account())}


class SettingsIn(BaseModel):
    enabled: bool = False
    dc_id: int | None = None
    time: str = "02:30"
    keep: int = 7
    snapshot_enabled: bool = False
    snapshot_keep: int = 14


@router.put("/settings")
def save_settings(body: SettingsIn, ad: AD = Depends(ad_dep)):
    permissions.require(ad.session, "backups.manage")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", body.time):
        raise HTTPException(400, "Time must be HH:MM (24h, UTC)")
    if body.enabled:
        dc = dcstore.get_dc(body.dc_id) if body.dc_id else None
        if not dc or not dc["ssh"].get("enabled") or dc.get("type") == "windows":
            raise HTTPException(400, "Choose a Samba DC with SSH configured")
    if body.snapshot_enabled and not service_account():
        raise HTTPException(400, "Scheduled snapshots run as the service account: configure one first (Settings > Service account)")
    s = get_settings()
    s.update(body.dict())
    s["keep"], s["snapshot_keep"] = max(1, min(body.keep, 365)), max(1, min(body.snapshot_keep, 365))
    _save_settings(s)
    audit(ad, "backup.settings", "", True, body.dict())
    return s


class RunIn(BaseModel):
    dc_id: int


@router.post("/run")
def run_now(body: RunIn, ad: AD = Depends(ad_dep)):
    permissions.require(ad.session, "backups.manage")
    dc = dcstore.get_dc(body.dc_id)
    if not dc:
        raise HTTPException(404, "Unknown DC")
    if not _run_lock.acquire(blocking=False):
        raise HTTPException(409, "A backup is already running")
    try:
        meta = run_backup(dc, ad.session.actor)
    except RemoteError as e:
        audit(ad, "backup.run", dc["name"], False, {"error": e.message})
        raise HTTPException(e.status, e.message)
    finally:
        _run_lock.release()
    audit(ad, "backup.run", dc["name"], True, {"id": meta["id"], "size": meta["size"]})
    return meta


@router.get("/{bid}/download")
def download(bid: str, ad: AD = Depends(ad_dep)):
    permissions.require(ad.session, "backups.manage")
    enc, meta_path = _paths(bid)
    if not os.path.exists(enc):
        raise HTTPException(404, "Backup not found")
    with open(meta_path) as f:
        meta = json.load(f)
    audit(ad, "backup.download", bid, True)
    return StreamingResponse(_decrypt_stream(enc), media_type="application/x-bzip2",
                             headers={"Content-Disposition": f'attachment; filename="{meta.get("file") or bid + ".tar.bz2"}"'})


@router.delete("/{bid}")
def remove(bid: str, ad: AD = Depends(ad_dep)):
    permissions.require(ad.session, "backups.manage")
    for p in _paths(bid):
        if os.path.exists(p):
            os.remove(p)
    audit(ad, "backup.delete", bid, True)
    return {"ok": True}


# ------------------------------------------------------------------ scheduler
def _scheduled_snapshot(s):
    from .. import snapshot as snapmod
    sa = service_account()
    if not sa:
        raise RuntimeError("no service account")
    from ..sessions import service_account_dc
    dc = service_account_dc()
    ad = AD(connect(dc, sa["username"], sa["password"]), dc, actor="system:scheduler", actor_type="system")
    ad.session = SimpleNamespace(kind="system", dn="", upn="", username="scheduler", actor="system:scheduler",
                                 password=lambda: "")
    try:
        meta = snapmod.save(snapmod.capture(ad, note=f"Scheduled {dt.datetime.now(dt.timezone.utc):%Y-%m-%d}", actor="system:scheduler"))
        snapmod.prune(s["snapshot_keep"])
        return meta
    finally:
        ad.close()


def _tick():
    s = get_settings()
    now = dt.datetime.now(dt.timezone.utc)
    hh, mm = (int(x) for x in s["time"].split(":"))
    due_today = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if now < due_today:
        return
    today = now.strftime("%Y-%m-%d")
    if s["enabled"] and s["dc_id"] and (s.get("last_backup") or "")[:10] != today and _run_lock.acquire(blocking=False):
        try:
            dc = dcstore.get_dc(s["dc_id"])
            meta = run_backup(dc, "system:scheduler", scheduled=True)
            _prune(s["keep"])
            s.update(last_backup=now.isoformat(timespec="seconds"), last_error=None)
            db.audit("system:scheduler", "system", dc["name"], "backup.run", meta["id"], True, {"size": meta["size"]})
        except Exception as e:  # noqa: BLE001
            s.update(last_backup=now.isoformat(timespec="seconds"), last_error=f"Backup: {getattr(e, 'message', e)}")
            db.audit("system:scheduler", "system", "", "backup.run", "", False, {"error": s["last_error"]})
        finally:
            _run_lock.release()
        _save_settings({**get_settings(), **{k: s[k] for k in ("last_backup", "last_error")}})
    if s["snapshot_enabled"] and (s.get("last_snapshot") or "")[:10] != today:
        try:
            meta = _scheduled_snapshot(s)
            upd = {"last_snapshot": now.isoformat(timespec="seconds")}
            db.audit("system:scheduler", "system", "", "snapshot.create", meta["id"], True, {"counts": meta["counts"]})
        except Exception as e:  # noqa: BLE001
            upd = {"last_snapshot": now.isoformat(timespec="seconds"), "last_error": f"Snapshot: {e}"}
            db.audit("system:scheduler", "system", "", "snapshot.create", "", False, {"error": str(e)})
        _save_settings({**get_settings(), **upd})


def start_scheduler():
    def loop():
        time.sleep(45)
        while True:
            try:
                _tick()
            except Exception:  # noqa: BLE001
                log.exception("backup scheduler")
            time.sleep(60)
    threading.Thread(target=loop, daemon=True, name="backup-scheduler").start()
