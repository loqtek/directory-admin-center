"""Console roles and permissions for local and SSO users.

People who sign in with their own AD account act as themselves: AD's own permissions decide
what they can change, so the console doesn't restrict them further. Local and SSO users act
through the service account, so the console decides what each of their roles may do.

Enforcement is central (sessions.get calls check()): every non-GET API request needs the
permission mapped to its path; requests that aren't mapped need 'settings.manage' (deny by
default). A few sensitive GET endpoints (LAPS, DC config files, downloads) need one too.
"""
import re

from fastapi import HTTPException

from . import db

PERMISSIONS = [
    # (id, group, label, description)
    ("users.manage", "Users & objects", "Create and edit users", "New users, attributes, account options and delegation."),
    ("users.password", "Users & objects", "Reset passwords & unlock", "Set a new password, force a change, unlock accounts."),
    ("users.enable", "Users & objects", "Enable / disable accounts", "Block or allow sign-in for users and computers."),
    ("objects.delete", "Users & objects", "Delete objects", "Delete users, groups, computers, contacts and OUs."),
    ("objects.edit", "Users & objects", "Edit any attribute, move & rename", "Attribute editor, moving and renaming objects, directory explorer changes."),
    ("objects.permissions", "Users & objects", "Change object permissions", "Edit ACLs and 'protect from accidental deletion'."),
    ("groups.manage", "Users & objects", "Create and edit groups", "New groups, scope and type."),
    ("groups.members", "Users & objects", "Edit group members", "Add and remove members, change someone's groups."),
    ("computers.manage", "Users & objects", "Manage computers", "Pre-stage and reset computer accounts."),
    ("contacts.manage", "Users & objects", "Manage contacts", "Create and edit mail contacts."),
    ("ous.manage", "Users & objects", "Create OUs", "New organizational units."),
    ("laps.read", "Users & objects", "Read LAPS passwords", "See managed local administrator passwords of computers."),
    ("recyclebin.restore", "Users & objects", "Restore deleted objects", "Bring back objects from the Recycle Bin / Deleted Objects."),
    ("macros.run", "Macros", "Run macros", "Use the onboarding, offboarding and custom macros. Each step of a custom macro also needs the permission for what it does."),
    ("macros.manage", "Macros", "Edit macros", "Create and change macros and their templates."),
    ("gpo.edit", "Group Policy", "Edit GPO settings", "Registry settings, SYSVOL files, status and names of GPOs."),
    ("gpo.link", "Group Policy", "Link GPOs", "Link, unlink, enforce and order GPOs; block inheritance."),
    ("gpo.create", "Group Policy", "Create and delete GPOs", ""),
    ("sysvol.sync", "Group Policy", "Sync SYSVOL", "Copy GPO files between DCs and reset SYSVOL permissions."),
    ("dns.edit", "Infrastructure", "Edit DNS", "Add and delete DNS records and zones."),
    ("domain.policy", "Infrastructure", "Edit password policies", "Default domain policy and fine-grained policies."),
    ("domain.sites", "Infrastructure", "Edit sites & subnets", ""),
    ("domain.roles", "Infrastructure", "Move FSMO roles", "Transfer or seize operations master roles; remove dead DCs."),
    ("domain.suffixes", "Infrastructure", "Edit sign-in name suffixes", "Extra names people can sign in with (UPN suffixes). Forest-wide."),
    ("replication.manage", "Infrastructure", "Manage replication", "Site links, DC replication options, connections, replicate now, KCC, end-to-end test."),
    ("dcs.manage", "Infrastructure", "Manage DC config, services & console", "Read/edit smb.conf and other DC files, start/stop services, run commands on DCs, set up SYSVOL replication."),
    ("dcs.add", "Infrastructure", "Add and remove domain controllers", "Turn a Linux server into a new Samba DC, or demote / clean up a DC (runs as you, or as the service account)."),
    ("certs.request", "Certificates", "Request certificates", "Submit certificate requests for someone else to approve."),
    ("certs.issue", "Certificates", "Issue and revoke certificates", "Approve requests, issue, export and revoke certificates. A user certificate can be used to sign in as that user, so treat this like an administrator right."),
    ("certs.manage", "Certificates", "Manage certificate authorities", "Create, import, export and delete CAs, and publish them to the domain."),
    ("m365.manage", "Microsoft 365", "Manage Microsoft 365 accounts", "See, create and change cloud accounts, assign licences, reset passwords and block sign-in, through the connected app."),
    ("google.manage", "Google", "Manage Google accounts", "See, create and change accounts in the connected Google Workspace, reset passwords and block sign-in."),
    ("stalwart.manage", "Mail server", "Manage mail server accounts", "See, create and change accounts on the connected Stalwart mail server, reset passwords and block sign-in."),
    ("snapshots.create", "Backup", "Take snapshots", ""),
    ("snapshots.restore", "Backup", "Restore from snapshots", "Also download, upload and delete snapshots."),
    ("backups.manage", "Backup", "Manage DC backups", "Run, schedule, download and delete full DC backups."),
    ("audit.view", "Console", "View the audit log", ""),
    ("settings.manage", "Console", "Manage console settings", "DCs, sign-in, SSO, roles, local users, service account, certificate."),
]
ALL = [p[0] for p in PERMISSIONS]

BUILTIN = {
    "admin": {"name": "Admin", "description": "Everything, including console settings.", "permissions": ALL, "locked": True},
    "operator": {"name": "Operator", "description": "Manages Active Directory; no console settings, DC consoles or backups.",
                 "permissions": [p for p in ALL if p not in ("settings.manage", "dcs.manage", "dcs.add", "backups.manage", "domain.roles", "domain.suffixes",
                                                             "snapshots.restore", "certs.issue", "certs.manage", "m365.manage", "google.manage", "stalwart.manage")]},
    "readonly": {"name": "Read-only", "description": "Can browse everything but change nothing.", "permissions": ["audit.view"]},
}

# (methods, path regex, permission). First match wins. Methods "*" = any, "W" = any non-GET.
RULES = [
    ("GET", r"^/api/computers/laps", "laps.read"),
    ("GET", r"^/api/dcs/\d+/(file|files|exec|samba-tool)", "dcs.manage"),
    ("GET", r"^/api/snapshots/[^/]+/download", "snapshots.restore"),
    ("GET", r"^/api/dcbackups/[^/]+/download", "backups.manage"),
    ("GET", r"^/api/settings/audit", "audit.view"),
    ("GET", r"^/api/settings/(m365|google|stalwart|dns|data|alerts)", "settings.manage"),
    ("W", r"^/api/notifications/", None),  # marks them read or hides them, for that person only
    ("GET", r"^/api/m365/", "m365.manage"),
    ("W", r"^/api/m365/", "m365.manage"),
    ("GET", r"^/api/google/", "google.manage"),
    ("W", r"^/api/google/", "google.manage"),
    ("GET", r"^/api/stalwart/", "stalwart.manage"),
    ("W", r"^/api/stalwart/", "stalwart.manage"),
    ("GET", r"^/api/live/(audit|failures)", "audit.view"),
    ("GET", r"^/api/live/(logs$|signin-log)", "dcs.manage"),
    ("W", r"^/api/live/signin-log", "dcs.manage"),
    ("W", r"^/api/users/reset-password", "users.password"),
    ("W", r"^/api/users/unlock", "users.password"),
    ("W", r"^/api/accounts/enable", "users.enable"),
    ("W", r"^/api/accounts/", "users.manage"),
    ("W", r"^/api/users$", "users.manage"),
    ("W", r"^/api/objects/delete", "objects.delete"),
    ("W", r"^/api/objects/memberof", "groups.members"),
    ("W", r"^/api/groups/members", "groups.members"),
    ("W", r"^/api/groups", "groups.manage"),
    ("W", r"^/api/computers", "computers.manage"),
    ("W", r"^/api/contacts", "contacts.manage"),
    ("W", r"^/api/ous", "ous.manage"),
    ("W", r"^/api/dir/(security|protect)", "objects.permissions"),
    ("DELETE", r"^/api/dir/object", "objects.delete"),
    ("W", r"^/api/dir/", "objects.edit"),
    ("W", r"^/api/macros/software/", "gpo.create"),
    ("W", r"^/api/macros/groups/", "groups.members"),
    ("POST", r"^/api/macros/stale/scan$", None),  # read-only search
    ("W", r"^/api/macros/stale/", "users.enable"),  # + objects.delete / objects.edit checked for delete / move
    ("W", r"^/api/macros/(drives|localadmin)/", "gpo.create"),
    ("W", r"^/api/macros/[^/]+/(run|bulk)", "macros.run"),
    ("W", r"^/api/macros", "macros.manage"),
    ("W", r"^/api/gpo/(link|block-inheritance)", "gpo.link"),
    ("POST", r"^/api/gpo$", "gpo.create"),
    ("DELETE", r"^/api/gpo$", "gpo.create"),
    ("W", r"^/api/gpo/", "gpo.edit"),
    ("W", r"^/api/sysvol/", "sysvol.sync"),
    ("W", r"^/api/dcs/dns/", "dns.edit"),
    ("W", r"^/api/dcs/", "dcs.manage"),
    ("W", r"^/api/domain/(password-policy|fgpp)", "domain.policy"),
    ("W", r"^/api/domain/(sites|subnets)", "domain.sites"),
    ("W", r"^/api/domain/fsmo", "domain.roles"),
    ("W", r"^/api/domain/upn-suffixes", "domain.suffixes"),
    ("W", r"^/api/roles/(move|remove-dead-dc)", "domain.roles"),
    ("W", r"^/api/roles/preflight", "domain.roles"),
    ("W", r"^/api/domain/(deleted|recycle-bin)", "recyclebin.restore"),
    ("W", r"^/api/replication/(new-dc|remove-dc|docker-dc)/", "dcs.add"),
    ("W", r"^/api/replication/sysvol-repl", "dcs.manage"),
    ("W", r"^/api/replication/", "replication.manage"),
    ("POST", r"^/api/snapshots$", "snapshots.create"),
    ("W", r"^/api/snapshots", "snapshots.restore"),
    ("W", r"^/api/dcbackups", "backups.manage"),
    ("POST", r"^/api/pki/requests$", "certs.request"),
    ("W", r"^/api/pki/(cas|settings)", "certs.manage"),
    ("W", r"^/api/pki/", "certs.issue"),
    ("W", r"^/api/setup/", "settings.manage"),
    ("W", r"^/api/settings/", "settings.manage"),
]
EXEMPT = re.compile(r"^/api/(auth|public)/")
_compiled = [(m, re.compile(p), perm) for m, p, perm in RULES]


def required(method: str, path: str):
    if EXEMPT.match(path):
        return None
    write = method not in ("GET", "HEAD", "OPTIONS")
    for m, rx, perm in _compiled:
        if (m == "W" and write) or m == method:
            if rx.match(path):
                return perm
    return "settings.manage" if write else None  # deny unknown writes by default


def roles() -> dict:
    stored = db.get_setting("roles", {}) or {}
    out = {}
    for rid, r in BUILTIN.items():
        out[rid] = {**r, "id": rid, "builtin": True, **({k: v for k, v in stored.get(rid, {}).items() if k == "permissions"}
                                                       if rid != "admin" else {})}
    for rid, r in stored.items():
        if rid not in BUILTIN:
            out[rid] = {**r, "id": rid, "builtin": False}
    for r in out.values():
        r["permissions"] = [p for p in r.get("permissions", []) if p in ALL]
    return out


def role_name(rid: str) -> str:
    r = roles().get(rid)
    return r["name"] if r else rid


def perms_for(session) -> set:
    if session.kind == "ad":
        return set(ALL)
    r = roles().get(session.role)
    return set(r["permissions"]) if r else set()


def has(session, perm: str) -> bool:
    return perm in perms_for(session)


def require(session, perm: str):
    if not has(session, perm):
        label = next((p[2] for p in PERMISSIONS if p[0] == perm), perm)
        raise HTTPException(403, f"Your role '{role_name(session.role)}' doesn't allow: {label}")


def check(session, method: str, path: str):
    perm = required(method, path)
    if perm and not has(session, perm):
        label = next((p[2] for p in PERMISSIONS if p[0] == perm), perm)
        raise HTTPException(403, f"Your role '{role_name(session.role)}' doesn't allow: {label}")


def save_role(rid: str, name: str, description: str, permissions: list):
    stored = db.get_setting("roles", {}) or {}
    if rid == "admin":
        raise HTTPException(400, "The Admin role always has every permission")
    if rid in BUILTIN:
        stored[rid] = {"permissions": [p for p in permissions if p in ALL]}
    else:
        stored[rid] = {"name": name.strip() or rid, "description": description.strip(),
                       "permissions": [p for p in permissions if p in ALL]}
    db.set_setting("roles", stored)


def delete_role(rid: str):
    if rid in BUILTIN:
        raise HTTPException(400, "Built-in roles can't be deleted")
    used = [r["username"] for r in db.query("SELECT username FROM local_users WHERE role=?", (rid,))]
    if used:
        raise HTTPException(409, f"Still assigned to: {', '.join(used[:10])}")
    oidc = db.get_setting("oidc", {}) or {}
    if any(m.get("role") == rid for m in oidc.get("role_mappings", [])) or oidc.get("default_role") == rid:
        raise HTTPException(409, "Still used by the single sign-on group mappings")
    stored = db.get_setting("roles", {}) or {}
    stored.pop(rid, None)
    db.set_setting("roles", stored)
