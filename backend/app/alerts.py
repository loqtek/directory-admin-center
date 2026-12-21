"""Alerts: watches the DCs, the directory and this console in the background, keeps what it finds for the bell in the
header, and emails it if wanted.

Two kinds of notification:
- a condition (DC2 is down) is open until it clears, and only reported again if it comes back;
- an event (a user was created) just happened. Events of one rule that follow each other closely become one entry.

Email goes out at most once per "group" interval with everything that waited, so one problem never sends a flood.
"""
import datetime as dt
import json
import logging
import re
import smtplib
import socket
import ssl
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from types import SimpleNamespace

from . import adutil, crypto, db, dcstore, dnsconf, msgraph, pki, tlsrt
from .ldapconn import AD, DCUnreachable, LdapError, connect, probe

log = logging.getLogger("app.alerts")
EVENT_WINDOW = 900        # events of one rule closer together than this become one notification
KEEP_DAYS, KEEP_ROWS = 90, 2000
ADMIN_GROUPS = {"512": "Domain Admins", "518": "Schema Admins", "519": "Enterprise Admins"}

# id, group, label, hint, severity, default bell, default email, number (label, default, min, max)
RULES = [
    ("dc_down", "Services", "A domain controller doesn't answer", "Checked every minute over LDAP; reported after two misses", "error", True, True, None),
    ("dns", "Services", "A server name can't be looked up", "The names of your DCs, through this container's DNS", "error", True, True, None),
    ("service_account", "Services", "The service account can't sign in", "", "error", True, True, None),
    ("replication", "Services", "Replication is failing or late", "Needs the service account", "error", True, True, None),
    ("backup", "Services", "A DC backup or scheduled snapshot failed", "", "error", True, True, None),
    ("certificates", "Services", "A certificate expires soon", "This console's, the DCs' LDAPS certificates, and the ones issued here", "warning", True, True, None),
    ("m365", "Services", "Microsoft 365, Google or the mail server can't be reached", "Only the ones that are connected", "warning", True, False, None),
    ("lockout", "Active Directory", "An account is locked out", "Needs the service account", "warning", True, False, None),
    ("bad_passwords", "Active Directory", "Repeated wrong passwords for an account", "Needs the service account. Samba only counts them when the domain has a lockout policy", "warning", True, False, ("At least", 5, 2, 100)),
    ("admin_groups", "Active Directory", "Members of an administrator group changed", "Administrators, Domain, Enterprise and Schema Admins. Needs the service account", "warning", True, True, None),
    ("user_created", "Active Directory", "A user was created", "By anyone, with any tool. Needs the service account", "info", False, False, None),
    ("user_deleted", "Active Directory", "A user was deleted", "Needs the service account", "info", True, False, None),
    ("gpo_changed", "Active Directory", "A Group Policy was created, changed or deleted", "Needs the service account", "info", False, False, None),
    ("failed_logins", "This console", "Repeated failed sign-ins to this console", "Within 10 minutes", "warning", True, True, ("At least", 5, 2, 100)),
    ("settings_changed", "This console", "Someone changed this console's settings", "", "info", False, False, None),
]
RULE = {r[0]: r for r in RULES}
SOURCES = {"console": "Changes made in this console", "ad": "Changes in Active Directory", "dclog": "A log on a Samba DC (over SSH)"}
EMAIL_DEFAULTS = {"enabled": False, "host": "", "port": 587, "security": "starttls", "verify_tls": True, "username": "", "password": "", "sender": "", "to": [],
                  "group_minutes": 10, "send_resolved": True, "console_url": ""}


# ------------------------------------------------------------------ settings
def get_config() -> dict:
    c = db.get_setting("alerts") or {}
    rules = {}
    for rid, _, _, _, _, bell, email, num in RULES:
        r = (c.get("rules") or {}).get(rid) or {}
        rules[rid] = {"bell": r.get("bell", bell), "email": r.get("email", email), **({"number": int(r.get("number") or num[1])} if num else {})}
    return {"rules": rules, "custom": c.get("custom") or [], "email": {**EMAIL_DEFAULTS, **(c.get("email") or {})}}


def save_config(c):
    db.set_setting("alerts", c)


def _state() -> dict:
    return db.get_setting("alerts_state") or {}


def _route(rule: str):
    """(bell, email) for a rule, or (False, False) when it's off or gone."""
    c = get_config()
    if rule.startswith("custom:"):
        r = next((x for x in c["custom"] if f"custom:{x['id']}" == rule), None)
        if not r or not r.get("enabled", True):
            return False, False
    elif rule == "email":
        return True, False        # problems with sending email can't be emailed
    else:
        r = c["rules"].get(rule) or {}
    return bool(r.get("bell")), bool(r.get("email")) and c["email"]["enabled"]


def _on(rule: str) -> bool:
    return any(_route(rule))


# ------------------------------------------------------------------ storing
def event(rule: str, severity: str, one: str, many: str, item: str, link: str = "", needs: str = ""):
    """Something happened. one: title for a single one; many: title with {n}; item: one line of detail."""
    bell, email = _route(rule)
    if not bell and not email:
        return
    now, item = time.time(), item.strip()[:500]
    last = db.query("SELECT * FROM notifications WHERE rule=? AND kind='event' AND last_ts>? AND email<>2 ORDER BY id DESC LIMIT 1", (rule, now - EVENT_WINDOW))
    if last and last[0]["severity"] == severity:
        r = last[0]
        n, lines = r["count"] + 1, r["detail"].split("\n")
        detail = r["detail"] + "\n" + item if len(lines) < 10 else r["detail"] if lines[-1].startswith("…") else r["detail"] + "\n… and more"
        db.execute("UPDATE notifications SET count=?, title=?, detail=?, last_ts=?, email=? WHERE id=?", (n, many.format(n=n), detail, now, 1 if email else r["email"], r["id"]))
        db.execute("DELETE FROM notif_dismissed WHERE nid=?", (r["id"],))
        return
    db.execute("INSERT INTO notifications(rule, kind, key, severity, title, detail, link, needs, ts, last_ts, count, bell, email) VALUES(?,'event','',?,?,?,?,?,?,?,1,?,?)",
               (rule, severity, one, item, link, needs, now, now, int(bell), int(email)))


def conditions(rule: str, found: dict, key_prefix: str = ""):
    """The complete list of open problems of a rule right now: {key: (severity, title, detail, link)}.
    New ones are reported, known ones updated, and those that are gone marked as resolved."""
    bell, email = _route(rule)
    now = time.time()
    rows = {r["key"]: r for r in db.query("SELECT * FROM notifications WHERE rule=? AND kind='condition' AND resolved IS NULL", (rule,)) if r["key"].startswith(key_prefix)}
    for key, r in rows.items():
        if key in found and (bell or email):
            sev, title, detail, link = found[key]
            worse = sev == "error" and r["severity"] != "error"
            db.execute("UPDATE notifications SET severity=?, title=?, detail=?, link=?, last_ts=?, email=? WHERE id=?",
                       (sev, title, detail, link, now, 1 if worse and email else r["email"], r["id"]))
        else:
            # 2 = the problem was emailed, so say that it's over (3); if the email never went out, don't bother
            tell = r["email"] == 2 and get_config()["email"]["send_resolved"] and (bell or email)
            db.execute("UPDATE notifications SET resolved=?, last_ts=?, email=? WHERE id=?", (now, now, 3 if tell else 0 if r["email"] == 1 else r["email"], r["id"]))
    if bell or email:
        for key, (sev, title, detail, link) in found.items():
            if key not in rows:
                db.execute("INSERT INTO notifications(rule, kind, key, severity, title, detail, link, needs, ts, last_ts, count, bell, email) VALUES(?,'condition',?,?,?,?,?,'',?,?,1,?,?)",
                           (rule, key, sev, title, detail, link, now, now, int(bell), int(email)))


def prune():
    db.execute("DELETE FROM notifications WHERE (resolved IS NOT NULL OR kind='event') AND last_ts<?", (time.time() - KEEP_DAYS * 86400,))
    db.execute("DELETE FROM notifications WHERE (resolved IS NOT NULL OR kind='event') AND id NOT IN (SELECT id FROM notifications ORDER BY id DESC LIMIT ?)", (KEEP_ROWS,))
    db.execute("DELETE FROM notif_dismissed WHERE nid NOT IN (SELECT id FROM notifications)")


def _open(dn: str) -> str:
    return "/users?open=" + urllib.parse.quote(dn)


# ------------------------------------------------------------------ checks: services
_misses: dict = {}


def check_dcs():
    dcs = dcstore.list_dcs(False)
    lost, down = {}, {}

    def one(dc):
        if not re.match(r"^[\d.]+$|:", dc["host"]):
            try:
                socket.getaddrinfo(dc["host"], None)
            except OSError:
                return dc, "dns", ""
        p = probe({**dc, "verify_tls": False})
        return dc, "ok" if p["ok"] else "down", str(p.get("error") or "")
    with ThreadPoolExecutor(max_workers=min(8, len(dcs) or 1)) as ex:
        for dc, st, err in ex.map(one, dcs):
            _misses[dc["id"]] = 0 if st == "ok" else _misses.get(dc["id"], 0) + 1
            if st == "dns":
                if _misses[dc["id"]] >= 2:
                    lost[f"dns:{dc['id']}"] = ("error", f"{dc['host']} can't be looked up", f"The DNS servers of this container ({', '.join(dnsconf.current()) or 'none'}) don't know {dc['name']}'s name, so the console can't reach it.", "/settings/dns")
            elif st == "down" and _misses[dc["id"]] >= 2:
                down[f"dc:{dc['id']}"] = ("error", f"{dc['name']} doesn't answer", f"{dc['host']}:{dc.get('port')} {err[:300]}".strip(), "/dcs")
    conditions("dc_down", down)
    conditions("dns", lost)


def check_certificates():
    found = {}

    def add(key, name, left, link, what=""):
        if left < 30:
            found[key] = ("error" if left < 7 else "warning", f"{name} {'has expired' if left < 0 else 'expires today' if left == 0 else f'expires in {left} day' + ('s' if left != 1 else '')}", what, link)
    days = lambda iso: (dt.datetime.fromisoformat(iso) - dt.datetime.now(dt.timezone.utc)).days  # noqa: E731
    try:
        d = pki.describe(tlsrt.read_server_chain()[0])
        if tlsrt.get_config()["mode"] == "uploaded" or d["days_left"] < 7:  # the others renew themselves
            add("console", "This console's HTTPS certificate", d["days_left"], "/settings/certificate")
    except Exception:  # noqa: BLE001
        pass
    from .routers import live
    served = set()
    for dc in dcstore.list_dcs(False):
        left = live._ldaps_cert_days(dc)
        if left is not None:
            served.add(dc["host"].lower())
            add(f"ldaps:{dc['id']}", f"{dc['name']}'s LDAPS certificate", left, "/certificates/ldaps")
    for c in db.doc_list("pki_certs"):
        if not c.get("revoked") and not c.get("replaced_by") and c["cn"].lower() not in served and days(c["not_after"]) >= -7:
            add(f"cert:{c['id']}", f"The certificate for {c['cn']}", days(c["not_after"]), "/certificates/ldaps" if c["profile"] == "dc" else "/certificates")
    ms = msgraph.get_config()
    if ms["enabled"] and ms["auth"] == "cert" and ms["cert"]:
        add("m365", "The certificate for Microsoft 365", days(ms["cert"]["not_after"]), "/settings/microsoft", "Make a new one and upload it to Entra")
    conditions("certificates", found)


def check_m365():
    found = {}
    cfg = msgraph.get_config()
    if cfg["enabled"]:
        try:
            msgraph.sign_in(cfg, fresh=True)
        except msgraph.GraphError as e:
            found["m365"] = ("warning", "Microsoft 365 can't be reached", e.message, "/settings/microsoft")
    from .routers import google, stalwart
    for key, p, ask in (("google", google, lambda: google._sign_in(google.get_config(), fresh=True)), ("stalwart", stalwart, stalwart._domains)):
        if p.enabled():
            try:
                ask()
            except msgraph.GraphError as e:
                found[key] = ("warning", f"{p.LABEL} can't be reached", e.message, f"/settings/{key}")
    conditions("m365", found)


# ------------------------------------------------------------------ checks: Active Directory (as the service account)
def open_service_ad():
    """A connection as the service account, or None when there is none or no DC answers."""
    from . import sessions
    sa = sessions.service_account()
    home = sessions.service_account_dc() if sa else None
    if not home:
        conditions("service_account", {})
        return None
    dcs = [home] + [d for d in dcstore.list_dcs(False) if d["id"] != home["id"] and d.get("domain", "").lower() == home.get("domain", "").lower()]
    for dc in dcs:
        try:
            ad = AD(connect(dc, sa["username"], sa["password"]), dc, actor="system:alerts", actor_type="system")
        except DCUnreachable:
            continue
        except LdapError as e:
            if e.status == 401:
                conditions("service_account", {"sa": ("error", "The service account can't sign in", f"{sa['username']}: {e.message}. Local and SSO users can't work in AD until this is fixed.", "/settings/service-account")})
                return None
            continue
        ad.session = SimpleNamespace(kind="system", role="", dn="", upn="", username="alerts", display_name="Alerts", actor="system:alerts", password=lambda: "")
        conditions("service_account", {})
        return ad
    return None


def check_accounts(ad):
    from .routers import live
    s = live.summary(hours=1, ad=ad)
    locked = {f"lock:{x['dn'].lower()}": ("warning", f"{x['name'] or x['account']} is locked out", f"{x['account']}, since {time.strftime('%Y-%m-%d %H:%M', time.gmtime(x['time']))} UTC", _open(x['dn'])) for x in s["locked"]}
    conditions("lockout", locked)
    least = get_config()["rules"]["bad_passwords"]["number"]
    conditions("bad_passwords", {f"bad:{b['dn'].lower()}": ("warning", f"Wrong passwords for {b['account']}", f"{b['count']} in a row, last on {b['dc']}", _open(b['dn']))
                                 for b in s["bad"] if b["count"] >= least and not b["locked"] and f"lock:{b['dn'].lower()}" not in locked})


def check_admin_groups(ad, st):
    if not _on("admin_groups"):
        st.pop("admins", None)
        return
    sids = {f"{ad.info['domain_sid']}-{rid}": n for rid, n in ADMIN_GROUPS.items()} | {"S-1-5-32-544": "Administrators"}
    now = {}
    for sid, name in sids.items():
        e = ad.search(ad.base, f"(objectSid={adutil.sid_ldap_escape(sid)})", attrs=["member"], limit=1)
        if e:
            now[name] = sorted(e[0]["attributes"].get("member") or [])
    before = st.get("admins")
    if before is not None and st.get("admins_domain") == ad.info["domain"]:
        for name, members in now.items():
            old = {m.lower() for m in before.get(name, members)}
            new = {m.lower() for m in members}
            for m in members:
                if m.lower() not in old:
                    event("admin_groups", "warning", f"{adutil.rdn_value(m)} was added to {name}", "{n} changes to administrator groups", f"Added to {name}: {m}", "/groups")
            for m in before.get(name, []):
                if m.lower() not in new:
                    event("admin_groups", "warning", f"{adutil.rdn_value(m)} was removed from {name}", "{n} changes to administrator groups", f"Removed from {name}: {m}", "/groups")
    st["admins"], st["admins_domain"] = now, ad.info["domain"]


def matches(text: str, pattern: str) -> bool:
    """Case-insensitive 'contains'. * stands for anything in between; no regular expressions, so no pattern can hang this."""
    at, text = 0, text.lower()
    for part in pattern.lower().split("*"):
        part = part.strip() if len(pattern.strip("* ")) else part
        if not part:
            continue
        i = text.find(part, at)
        if i < 0:
            return False
        at = i + len(part)
    return bool(pattern.strip("* "))


def change_text(r) -> str:
    return " ".join(x for x in (r["what"], r["type"] or "", r["name"], r["account"], r["dn"], ", ".join(r["attrs"])) if x)


def check_changes(ad, st):
    from .routers import live
    custom = [c for c in get_config()["custom"] if c["source"] == "ad" and c.get("enabled", True)]
    r = live.changes(usn=int(st.get("usn") or 0), host=st.get("host") or "", ad=ad)
    if not r["reset"]:
        for x in reversed(r["rows"]):
            who = x["name"] + (f" ({x['account']})" if x["account"] and x["account"] != x["name"] else "")
            if x["type"] == "user" and x["what"] == "created":
                event("user_created", "info", f"User created: {who}", "{n} users were created", f"{who} in {adutil.parent_dn(x['dn'])}", _open(x['dn']))
            elif x["type"] == "user" and x["what"] == "deleted":
                event("user_deleted", "info", f"User deleted: {who}", "{n} users were deleted", f"{who}, was in {x['dn']}", "/recycle-bin")
            elif "cn=policies,cn=system," in x["dn"].lower() and x["name"].startswith("{") or x["type"] == "gpo":
                event("gpo_changed", "info", f"Group Policy {x['what']}: {x['name']}", "{n} Group Policy changes", f"{x['what'].capitalize()}: {x['name']}", "/gpo")
            for c in custom:
                if not (x["quiet"] and x["what"] == "changed") and matches(change_text(x), c["text"]):
                    event(f"custom:{c['id']}", c["severity"], c["name"], c["name"] + " ({n} times)", f"{x['what'].capitalize()} {x['type'] or 'object'}: {who}, {x['dn']}" + (f" ({', '.join(x['attrs'][:8])})" if x["attrs"] else ""), "/live")
    st["usn"], st["host"] = r["usn"], r["host"]


def check_replication(ad):
    from .routers.replication import status
    found = {}
    for p in status(None, ad)["problems"]:
        if p["severity"] in ("error", "warning"):
            found[f"repl:{p['title']}"] = (p["severity"], p["title"], (p.get("detail") or "")[:500], "/replication/status")
    conditions("replication", found)


# ------------------------------------------------------------------ checks: this console's own log
def audit_text(r) -> str:
    return " ".join(x for x in (r["actor"], r["action"], r["target"] or "", r["dc"] or "", "success" if r["success"] else "failed", r["details"] or "") if x)


def check_audit(st):
    rows = db.query("SELECT * FROM audit WHERE id>? ORDER BY id LIMIT 500", (int(st.get("audit") or 0),))
    if st.get("audit") is None:  # first run: only what happens from now on
        st["audit"] = (db.query("SELECT MAX(id) AS m FROM audit")[0]["m"] or 0)
        return
    custom = [c for c in get_config()["custom"] if c["source"] == "console" and c.get("enabled", True)]
    for r in rows:
        st["audit"] = r["id"]
        why = (json.loads(r["details"]) or {}).get("error", "") if r["details"] and not r["success"] else ""
        if not r["success"] and (r["action"] == "backup.run" or r["action"] == "snapshot.create" and r["actor_type"] == "system"):
            event("backup", "error", "A DC backup failed" if r["action"] == "backup.run" else "The scheduled snapshot failed", "{n} backups failed", f"{r['dc'] or ''} {why}".strip(), "/backup/dc" if r["action"] == "backup.run" else "/backup/snapshots")
        if r["success"] and (r["action"].split(".")[0] in ("settings", "m365", "tls", "data") or r["action"] in (
                "google.settings", "google.connect", "google.disconnect", "stalwart.connect", "stalwart.disconnect", "stalwart.link", "stalwart.unlink")) and r["action"] not in ("m365.user_create", "m365.user_edit", "m365.licences", "m365.block", "m365.unblock", "m365.sign_out", "m365.password"):
            event("settings_changed", "info", "Console settings were changed", "{n} changes to console settings", f"{r['actor']}: {r['action']} {r['target'] or ''}", "/audit", "audit.view")
        for c in custom:
            if matches(audit_text(r), c["text"]):
                event(f"custom:{c['id']}", c["severity"], c["name"], c["name"] + " ({n} times)", f"{r['actor']}: {r['action']} {r['target'] or ''}{'' if r['success'] else ' (failed)'}", "/audit", "audit.view")


def check_logins():
    least = get_config()["rules"]["failed_logins"]["number"]
    rows = db.query("SELECT target, details FROM audit WHERE action='auth.login' AND success=0 AND ts>?", (time.time() - 600,))
    found = {}
    if len(rows) >= least:
        names = {}
        for r in rows:
            names[r["target"] or "?"] = names.get(r["target"] or "?", 0) + 1
        found["logins"] = ("warning", f"{len(rows)} failed sign-ins to this console in 10 minutes", ", ".join(f"{k[:80]} ({v})" for k, v in sorted(names.items(), key=lambda x: -x[1])[:8]), "/audit")
    conditions("failed_logins", found)


# ------------------------------------------------------------------ checks: logs on the DCs
_log_at: dict = {}   # (dc id, source) -> (reader, last line seen)


def check_dc_logs():
    from fastapi import HTTPException
    from .routers import live
    rules = [c for c in get_config()["custom"] if c["source"] == "dclog" and c.get("enabled", True)]
    wanted = {}
    for c in rules:
        for dc in dcstore.list_dcs(False):
            if (not c.get("dc_id") or c["dc_id"] == dc["id"]) and dc.get("type") != "windows" and dc["ssh"].get("enabled"):
                wanted.setdefault((dc["id"], c.get("log") or "samba"), (dc, []))[1].append(c)
    trouble: dict = {f"custom:{c['id']}": {} for c in rules}
    for key, (dc, cs) in wanted.items():
        try:
            t = live._tail(dc, key[1])
            err = t.error
        except HTTPException as e:
            t, err = None, str(e.detail)
        if err:
            for c in cs:
                trouble[f"custom:{c['id']}"][f"log:{key[0]}:{key[1]}"] = ("warning", f"“{c['name']}” can't read a log on {dc['name']}", f"{live.SOURCES[key[1]]['label']}: {err[:300]}", "/dcs")
            continue
        t.polled = time.time()
        reader, last = _log_at.get(key, (None, 0))
        if reader is not t:
            # a new reader starts with old lines: let them pass, they were there before
            if time.time() - t.started < 8:
                continue
            with t.lock:
                _log_at[key] = (t, t.seq)
            continue
        with t.lock:
            lines, seq = [x["x"] for x in t.lines if x["n"] > last], t.seq
        _log_at[key] = (t, seq)
        for x in lines:
            for c in cs:
                if matches(x, c["text"]):
                    event(f"custom:{c['id']}", c["severity"], c["name"], c["name"] + " ({n} times)", f"{dc['name']}: {x}", "/live", "dcs.manage")
    for rule, found in trouble.items():
        conditions(rule, found, "log:")
    for key in [k for k in _log_at if k not in wanted]:
        _log_at.pop(key)


# ------------------------------------------------------------------ email
ADDRESS = re.compile(r"^[^@\s<>,;\"]{1,64}@[A-Za-z0-9.-]{1,253}$")


def send(e: dict, subject: str, body: str):
    """One message over SMTP. Raises ValueError with an explanation."""
    if not e["host"] or not e["sender"] or not e["to"]:
        raise ValueError("Enter the mail server, the sender and at least one recipient")
    for a in [e["sender"], *e["to"]]:
        if not ADDRESS.match(a):
            raise ValueError(f"“{a}” isn't an email address")
    if e["username"] and e["security"] == "none":
        raise ValueError("Without encryption the password would be readable on the network. Use STARTTLS or TLS, or leave the user name empty.")
    m = EmailMessage()
    m["Subject"] = re.sub(r"\s+", " ", subject)[:200]
    m["From"], m["To"], m["Date"], m["Message-ID"] = f"Directory Admin Center <{e['sender']}>", ", ".join(e["to"]), formatdate(), make_msgid(domain=e["sender"].split("@")[1])
    m["Auto-Submitted"] = "auto-generated"
    m.set_content(body)
    ctx = ssl.create_default_context()
    if e["verify_tls"]:
        roots = "\n".join(d["cert"] for d in db.doc_list("pki_cas") if d["kind"] == "root")
        if roots.strip():
            ctx.load_verify_locations(cadata=roots)  # an internal mail server with a certificate from a CA imported here
    else:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    where = f"{e['host']}:{e['port']}"
    try:
        cls = smtplib.SMTP_SSL if e["security"] == "tls" else smtplib.SMTP
        with cls(e["host"], int(e["port"]), timeout=20, **({"context": ctx} if e["security"] == "tls" else {})) as s:
            if e["security"] == "starttls":
                s.starttls(context=ctx)
            if e["username"]:
                s.login(e["username"], crypto.decrypt(e["password"]))
            refused = s.send_message(m)
        if refused:
            raise ValueError("The mail server refused: " + ", ".join(f"{k} ({v[1].decode(errors='replace')})" for k, v in refused.items()))
    except ssl.SSLCertVerificationError as x:
        raise ValueError(f"The certificate of {where} isn't trusted: {x.verify_message}. If it comes from your own CA, import that under Certificates.")
    except ssl.SSLError as x:
        raise ValueError(f"No encrypted connection with {where} ({x.reason or x}). Port 465 usually needs TLS, port 587 STARTTLS.")
    except smtplib.SMTPNotSupportedError as x:
        raise ValueError(f"{where}: {x}")
    except smtplib.SMTPAuthenticationError as x:
        raise ValueError(f"{where} refused the user name or password: {x.smtp_error.decode(errors='replace')[:300]}")
    except smtplib.SMTPRecipientsRefused as x:
        raise ValueError("The mail server refused: " + "; ".join(f"{k}: {v[1].decode(errors='replace')}" for k, v in x.recipients.items())[:400])
    except smtplib.SMTPResponseException as x:
        raise ValueError(f"{where} answered {x.smtp_code}: {(x.smtp_error if isinstance(x.smtp_error, str) else x.smtp_error.decode(errors='replace'))[:300]}")
    except (smtplib.SMTPException, OSError) as x:
        raise ValueError(f"Can't send through {where}: {x}")


def compose(rows, e) -> tuple:
    order = {"error": 0, "warning": 1, "info": 2}
    new = sorted((r for r in rows if r["email"] == 1), key=lambda r: (order.get(r["severity"], 3), -r["last_ts"]))
    over = [r for r in rows if r["email"] == 3]
    first = new[0]["title"] if new else f"Resolved: {over[0]['title']}"
    more = len(new) + len(over) - 1
    subject = f"[Directory Admin Center] {first}" + (f" (and {more} more)" if more else "")
    stamp = lambda t: time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))  # noqa: E731
    url = e["console_url"].rstrip("/")
    out = []
    for r in new:
        out.append(f"{r['severity'].upper()}: {r['title']}\n{stamp(r['last_ts'])}" + (f"\n{r['detail']}" if r["detail"] else "") + (f"\n{url}{r['link'].split('?')[0]}" if url and r["link"] else ""))
    if over:
        out.append("RESOLVED\n" + "\n".join(f"{r['title']} ({stamp(r['resolved'])})" for r in over))
    return subject, "\n\n".join(out) + "\n\n-- \nSent by Directory Admin Center. Choose what is emailed under Settings > Alerts & email.\n"


_mail = {"last": 0.0, "retry": 0.0, "fails": 0}


def mailer():
    e = get_config()["email"]
    if not e["enabled"]:
        db.execute("UPDATE notifications SET email=0 WHERE email IN (1,3)")
        conditions("email", {})
        return
    now = time.time()
    if now < _mail["retry"] or now - _mail["last"] < e["group_minutes"] * 60:
        return
    rows = db.query("SELECT * FROM notifications WHERE email IN (1,3) ORDER BY id LIMIT 100")
    if not rows:
        return
    try:
        send(e, *compose(rows, e))
    except ValueError as x:
        _mail["fails"] += 1
        _mail["retry"] = now + min(3600, 60 * 2 ** min(_mail["fails"], 6))
        conditions("email", {"email": ("error", "Alerts can't be emailed", str(x)[:500], "/settings/alerts")})
        db.execute("UPDATE notifications SET email=0 WHERE email IN (1,3) AND last_ts<?", (now - 86400,))  # a day late helps nobody
        return
    _mail.update(last=now, retry=0.0, fails=0)
    for r in rows:
        db.execute("UPDATE notifications SET email=? WHERE id=? AND email=?", (2 if r["email"] == 1 else 4, r["id"], r["email"]))
    conditions("email", {})


# ------------------------------------------------------------------ the loop
STATUS = {"last": 0.0, "ad": None}     # ad: whether the checks inside AD could run
_due: dict = {}


def _every(name: str, seconds: float) -> bool:
    if time.time() < _due.get(name, 0):
        return False
    _due[name] = time.time() + seconds
    return True


def _safely(fn, *a):
    try:
        fn(*a)
    except Exception as e:  # noqa: BLE001 - one broken check mustn't stop the others
        log.warning("%s: %s", fn.__name__, getattr(e, "message", None) or getattr(e, "detail", None) or e)


def tick():
    st = _state()
    before = json.dumps(st, sort_keys=True)
    _safely(check_audit, st)
    _safely(check_logins)
    _safely(check_dc_logs)
    if dcstore.list_dcs(False):
        if _every("dcs", 60):
            _safely(check_dcs)
        if _every("ad", 60):
            ad = open_service_ad()
            STATUS["ad"] = ad is not None
            if ad is not None:
                try:
                    _safely(check_accounts, ad)
                    _safely(check_admin_groups, ad, st)
                    _safely(check_changes, ad, st)
                    if _on("replication") and _every("replication", 300):
                        _safely(check_replication, ad)
                finally:
                    ad.close()
    if _every("certs", 3600):
        _safely(check_certificates)
        _safely(prune)
    if _every("m365", 1800):
        _safely(check_m365)
    if json.dumps(st, sort_keys=True) != before:
        db.set_setting("alerts_state", st)
    _safely(mailer)
    STATUS["last"] = time.time()


def recheck():
    """After a settings change: don't wait for the next round."""
    _due.clear()
    have = {f"custom:{c['id']}" for c in get_config()["custom"]}
    for r in db.query("SELECT DISTINCT rule FROM notifications WHERE rule LIKE 'custom:%' AND kind='condition' AND resolved IS NULL"):
        if r["rule"] not in have:
            conditions(r["rule"], {})
    _mail.update(last=0.0, retry=0.0, fails=0)


def start():
    def loop():
        time.sleep(20)
        while True:
            try:
                tick()
            except Exception:  # noqa: BLE001
                log.exception("alerts")
            time.sleep(10)
    threading.Thread(target=loop, daemon=True, name="alerts").start()
