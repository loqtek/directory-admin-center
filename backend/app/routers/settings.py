"""App settings: domain controllers, service account, local users, audit log."""
import csv
import io
import json
import re
import time

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from .. import crypto, db, dcstore, permissions, sessions, totp
from ..ldapconn import LdapError, connect, invalidate_info, probe
from ..sessions import audit, get as get_session, require_admin, service_account

router = APIRouter(prefix="/api/settings", tags=["settings"])


def _admin(request: Request):
    s = get_session(request)
    require_admin(s)
    return s


# ------------------------------------------------------------------ DCs
@router.get("/dcs")
def list_dcs(request: Request):
    get_session(request)
    return [dcstore.public(d) for d in dcstore.list_dcs()]


@router.post("/dcs")
def save_dc(body: dict, request: Request):
    s = _admin(request)
    if not body.get("host"):
        raise HTTPException(400, "Host is required")
    dc_id = dcstore.save_dc(body)
    invalidate_info(dc_id)
    audit(s, "settings.dc_save", body.get("host"), True, {"id": dc_id})
    return dcstore.public(dcstore.get_dc(dc_id))


@router.delete("/dcs/{dc_id}")
def delete_dc(dc_id: int, request: Request):
    s = _admin(request)
    if len(dcstore.list_dcs()) <= 1:
        raise HTTPException(400, "Cannot remove the last domain controller")
    dc = dcstore.get_dc(dc_id)
    db.doc_delete("dcs", dc_id)
    invalidate_info(dc_id)
    audit(s, "settings.dc_delete", dc["host"] if dc else str(dc_id), True)
    return {"ok": True}


@router.post("/dcs/test")
def test_dc(body: dict, request: Request):
    """Probe LDAP connectivity of an unsaved DC config; optionally test a bind."""
    s = _admin(request)
    dc = dcstore._defaults(body)
    dc.setdefault("id", 0)
    p = probe(dc)
    result = {"ldap": {"ok": p["ok"], "latency_ms": p.get("latency_ms"), "error": p.get("error")}}
    if p["ok"]:
        root = p["rootdse"]
        result["ldap"]["dns_host"] = (root.get("dnsHostName") or [""])[0]
        result["ldap"]["default_nc"] = (root.get("defaultNamingContext") or [""])[0]
        if s.kind == "ad":
            try:
                c = connect(dc, s.upn or s.username, s.password())
                c.unbind()
                result["bind"] = {"ok": True}
            except LdapError as e:
                result["bind"] = {"ok": False, "error": e.message}
    return result


@router.post("/dcs/{dc_id}/reset-host-key")
def reset_host_key(dc_id: int, request: Request):
    s = _admin(request)
    dcstore.set_host_key(dc_id, "")
    audit(s, "settings.dc_reset_hostkey", str(dc_id), True)
    return {"ok": True}


# ------------------------------------------------------------------ service account
class ServiceAccountIn(BaseModel):
    username: str = ""
    password: str = ""


@router.get("/service-account")
def get_sa(request: Request):
    _admin(request)
    sa = db.get_setting("service_account") or {}
    return {"username": sa.get("username", ""), "has_password": bool(sa.get("password"))}


@router.put("/service-account")
def set_sa(body: ServiceAccountIn, request: Request):
    s = _admin(request)
    if not body.username:
        db.set_setting("service_account", {})
        audit(s, "settings.service_account_clear", "", True)
        return {"ok": True}
    existing = db.get_setting("service_account") or {}
    pw = crypto.encrypt(body.password) if body.password else existing.get("password", "")
    # verify the credentials before saving
    dc = dcstore.default_dc()
    if dc:
        try:
            connect(dc, body.username, crypto.decrypt(pw)).unbind()
        except LdapError as e:
            raise HTTPException(400, f"Service account bind failed: {e.message}")
    db.set_setting("service_account", {"username": body.username, "password": pw})
    audit(s, "settings.service_account_set", body.username, True)
    return {"ok": True}


# ------------------------------------------------------------------ roles
@router.get("/roles")
def list_roles(request: Request):
    get_session(request)  # everyone may see the role names (e.g. for their own account)
    groups = []
    for pid, group, label, desc in permissions.PERMISSIONS:
        g = next((x for x in groups if x["name"] == group), None)
        if not g:
            g = {"name": group, "permissions": []}
            groups.append(g)
        g["permissions"].append({"id": pid, "label": label, "description": desc})
    used = {}
    for r in db.query("SELECT role, COUNT(*) AS n FROM local_users GROUP BY role"):
        used[r["role"]] = r["n"]
    return {"roles": [{**r, "local_users": used.get(rid, 0)} for rid, r in permissions.roles().items()], "groups": groups}


class RoleIn(BaseModel):
    id: str = ""
    name: str
    description: str = ""
    permissions: list[str] = []


@router.post("/roles")
def save_role(body: RoleIn, request: Request):
    s = _admin(request)
    rid = body.id.strip() or re.sub(r"[^a-z0-9]+", "-", body.name.strip().lower()).strip("-")
    if not rid:
        raise HTTPException(400, "Give the role a name")
    if not body.id and rid in permissions.roles():
        raise HTTPException(409, f"A role called '{body.name}' already exists")
    permissions.save_role(rid, body.name, body.description, body.permissions)
    audit(s, "settings.role_save", rid, True, {"permissions": body.permissions})
    return permissions.roles()[rid]


@router.delete("/roles/{rid}")
def delete_role(rid: str, request: Request):
    s = _admin(request)
    permissions.delete_role(rid)
    audit(s, "settings.role_delete", rid, True)
    return {"ok": True}


# ------------------------------------------------------------------ local users
class LocalUserIn(BaseModel):
    username: str
    password: str = ""
    role: str = "operator"  # admin | operator | readonly
    display_name: str = ""
    disabled: bool = False


@router.get("/local-users")
def local_users(request: Request):
    _admin(request)
    return db.query("SELECT username, role, display_name, disabled, created FROM local_users ORDER BY username")


@router.post("/local-users")
def save_local_user(body: LocalUserIn, request: Request):
    s = _admin(request)
    if body.role not in permissions.roles():
        raise HTTPException(400, "Unknown role")
    name = body.username.strip().lower()
    if not name:
        raise HTTPException(400, "Username required")
    existing = db.query("SELECT * FROM local_users WHERE username=?", (name,))
    if existing:
        if body.password:
            if len(body.password) < 10:
                raise HTTPException(400, "Local user passwords must be at least 10 characters")
            db.execute("UPDATE local_users SET password_hash=?, must_change=0 WHERE username=?", (crypto.hash_password(body.password), name))
        db.execute("UPDATE local_users SET role=?, display_name=?, disabled=? WHERE username=?",
                   (body.role, body.display_name, 1 if body.disabled else 0, name))
    else:
        if len(body.password) < 10:
            raise HTTPException(400, "Local user passwords must be at least 10 characters")
        db.execute("INSERT INTO local_users(username, password_hash, role, display_name, disabled, created) VALUES(?,?,?,?,?,?)",
                   (name, crypto.hash_password(body.password), body.role, body.display_name, 1 if body.disabled else 0,
                    time.time()))
    if body.disabled or (existing and (body.password or existing[0]["role"] != body.role)):
        sessions.destroy_user(name, keep=s.id)  # what they were signed in with no longer counts
    audit(s, "settings.local_user_save", name, True, {"role": body.role, "disabled": body.disabled})
    return {"ok": True}


@router.delete("/local-users/{username}")
def delete_local_user(username: str, request: Request):
    s = _admin(request)
    db.execute("DELETE FROM local_users WHERE username=?", (username.lower(),))
    totp.disable(f"local:{username.lower()}")
    sessions.destroy_user(username.lower())
    audit(s, "settings.local_user_delete", username, True)
    return {"ok": True}


# ------------------------------------------------------------------ general
@router.get("/general")
def general(request: Request):
    _admin(request)
    return {"extra_admin_groups": db.get_setting("extra_admin_groups", []),
            "service_account": bool(service_account())}


class GeneralIn(BaseModel):
    extra_admin_groups: list[str] = []


@router.put("/general")
def set_general(body: GeneralIn, request: Request):
    s = _admin(request)
    db.set_setting("extra_admin_groups", [g.strip() for g in body.extra_admin_groups if g.strip()])
    audit(s, "settings.general", "", True, body.dict())
    return {"ok": True}


@router.post("/dcs/ssh-test")
def dc_ssh_test(body: dict, request: Request):
    """Diagnose SSH with the values in the form (saved secrets are used for empty fields)."""
    from .. import sshdiag
    _admin(request)
    if not body.get("host") and not (body.get("ssh") or {}).get("host"):
        raise HTTPException(400, "Enter the DC host first")
    return sshdiag.diagnose(sshdiag.with_stored_secrets(body))


@router.get("/dcs/helper-script")
def helper_script(request: Request, user: str = "adac"):
    """The script that sets up a least-privileged SSH account on a Samba DC (run once there as root)."""
    from ..privhelper import setup_script
    _admin(request)
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
        raise HTTPException(400, "A Linux user name: lower case letters, digits, - and _")
    return {"user": user, "script": setup_script(user)}


# ------------------------------------------------------------------ two-step sign-in
@router.get("/totp")
def totp_settings(request: Request):
    _admin(request)
    return {"required": totp.required(), "accounts": totp.listing()}


class TotpIn(BaseModel):
    required: bool


@router.put("/totp")
def set_totp(body: TotpIn, request: Request):
    s = _admin(request)
    db.set_setting("totp_required", body.required)
    audit(s, "settings.totp", "required" if body.required else "optional", True)
    return {"ok": True}


class TotpResetIn(BaseModel):
    key: str


@router.post("/totp/reset")
def reset_totp(body: TotpResetIn, request: Request):
    """Someone lost their phone: they sign in with just their password again (and set it up anew if it's required)."""
    s = _admin(request)
    row = totp.get(body.key)
    if not row:
        raise HTTPException(404, "This account has no two-step sign-in")
    totp.disable(body.key)
    audit(s, "auth.totp_reset", row["name"], True)
    return {"ok": True}


# ------------------------------------------------------------------ sign-in page
PICKER_MODES = ("options", "always", "hidden")


@router.get("/signin")
def signin_settings(request: Request):
    _admin(request)
    d = dcstore.default_dc()
    return {"default_dc_id": d["id"] if d else None,
            "picker": db.get_setting("signin_picker", "options"),
            "route_by_upn": db.get_setting("signin_route_by_upn", True),
            "dcs": [{"id": x["id"], "name": x["name"], "domain": x["domain"], "host": x["host"],
                     "enabled": x.get("enabled", True)} for x in dcstore.list_dcs()]}


class SigninIn(BaseModel):
    default_dc_id: int
    picker: str = "options"      # options: under "Sign-in options" | always: on the form | hidden
    route_by_upn: bool = True    # user@otherdomain goes to that domain's DC automatically


@router.put("/signin")
def set_signin(body: SigninIn, request: Request):
    s = _admin(request)
    if body.picker not in PICKER_MODES:
        raise HTTPException(400, f"picker must be one of {', '.join(PICKER_MODES)}")
    dc = dcstore.get_dc(body.default_dc_id)
    if not dc or not dc.get("enabled", True):
        raise HTTPException(400, "Choose an enabled domain controller")
    if not dc.get("default"):
        for other in dcstore.list_dcs():
            want = other["id"] == dc["id"]
            if bool(other.get("default")) != want:
                other["default"] = want
                db.doc_save("dcs", other)
    db.set_setting("signin_picker", body.picker)
    db.set_setting("signin_route_by_upn", body.route_by_upn)
    audit(s, "settings.signin", dc["name"], True, body.dict())
    return {"ok": True}


# ------------------------------------------------------------------ audit
def _audit_rows(q: str, actor: str, action: str, since: float | None, limit: int):
    sql = "SELECT * FROM audit WHERE 1=1"
    params = []
    if q:
        sql += " AND (target LIKE ? OR details LIKE ? OR action LIKE ? OR actor LIKE ?)"
        params += [f"%{q}%"] * 4
    if actor:
        sql += " AND actor LIKE ?"
        params.append(f"%{actor}%")
    if action:
        sql += " AND action LIKE ?"
        params.append(f"{action}%")
    if since:
        sql += " AND ts >= ?"
        params.append(since)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(min(limit, 50000))
    rows = db.query(sql, params)
    for r in rows:
        r["details"] = json.loads(r["details"]) if r["details"] else None
        r["success"] = bool(r["success"])
    return rows


@router.get("/audit")
def audit_log(request: Request, q: str = "", actor: str = "", action: str = "", since: float | None = None,
              limit: int = 500):
    get_session(request)
    return _audit_rows(q, actor, action, since, limit)


@router.get("/audit/export")
def audit_export(request: Request, q: str = "", actor: str = "", action: str = "", since: float | None = None):
    _admin(request)
    rows = _audit_rows(q, actor, action, since, 50000)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["time_utc", "actor", "actor_type", "dc", "action", "target", "success", "details"])
    for r in rows:
        w.writerow([time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["ts"])), r["actor"], r["actor_type"], r["dc"],
                    r["action"], r["target"], r["success"], json.dumps(r["details"]) if r["details"] else ""])
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=audit.csv"})
