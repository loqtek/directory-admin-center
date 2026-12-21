"""Remove a domain controller from the domain.

* Online Samba DC with SSH: `samba-tool domain demote` runs on the DC itself (it hands its changes to
  another DC and removes its own objects), then Samba is stopped there and, optionally, the server is
  cleaned so it can be joined again.
* DC that is gone for good: `samba-tool domain demote --remove-other-dead-server` runs on another Samba
  DC with SSH (metadata cleanup).

Either way the console then withdraws the DC's SYSVOL-replication key from the PDC, removes DNS
records that still point at it, drops it from the console and checks the other DCs no longer list it.
Read-only checks (/preflight) come first; the removal runs as a background job polled like adding a DC.
"""
import base64
import datetime as dt
import shlex
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import adutil, db, dcstore, dnsrecord
from ..ldapconn import AD, LdapError
from ..remote import Remote, RemoteError, samba_tool_cmd
from ..sessions import ad_dep, audit, open_ad
from .dcjoin import JOBS, _jlock, _join_creds, _is_domain_admin, _log, _new_job, _skip, _Step, _user_dn, job_say

router = APIRouter(prefix="/api/replication/remove-dc", tags=["remove-dc"])
# a container made by the console: stop Samba, and don't start it again with the container
CONTAINER_OFF = "[ -x /usr/sbin/adac-samba ] && /usr/sbin/adac-samba disable; "

STEPS = [
    ("demote", "Remove it from Active Directory"),
    ("sysvolrepl", "Stop SYSVOL replication to it"),
    ("server", "Stop Samba on the server"),
    ("dns", "Remove its DNS records"),
    ("console", "Remove it from the console"),
    ("verify", "Check the other DCs no longer list it"),
]


class RemoveIn(BaseModel):
    host: str                 # dNSHostName of the DC to remove
    clean_server: bool = True  # online demote: also delete the server's (now stale) AD database and config
    force: bool = False        # online DC whose changes can't be handed over: stop it and remove it as dead
    confirm: str = ""         # the DC's name, typed by the admin (required for /start)


def _outbound_ok(r: Remote, partner: str, host: str, base: str, user: str, pw: str, step=None):
    """Can `partner` pull from `host`? (run on host; asks the partner to replicate the domain partition now)"""
    cmd, stdin = samba_tool_cmd(f"drs replicate {shlex.quote(partner)} {shlex.quote(host)} {shlex.quote(base)}", user, pw)
    res = step.run(r, cmd, stdin, timeout=300) if step is not None else r.run(cmd, stdin, timeout=300)
    return res["code"] == 0, res


def _check(checks, cid, label, state, detail):
    checks.append({"id": cid, "label": label, "state": state, "detail": detail})


def _preflight(ad: AD, b: RemoveIn):
    from .replication import _dc_record_for
    from .roles import ROLE_INFO, overview
    checks, facts = [], {}
    ov = overview(ad)
    dc = next((d for d in ov["dcs"] if (d["host"] or "").lower() == b.host.lower()), None)
    if not dc:
        # Not a DC of the domain you're signed in to: it may belong to another domain the console knows, or
        # already be gone from AD (e.g. a deleted lab). All that's left to do is to forget it in the console.
        rec = next((d for d in dcstore.list_dcs() if d["host"].lower() == b.host.lower()), None)
        here = ad.info["domain"].lower()
        other = (rec or {}).get("domain", "").lower()
        if rec and other and other != here:
            why = (f"{rec['name']} belongs to {other}, but you're signed in to {here}. To demote it, sign in to {other} "
                   "(Login page > Sign-in options) and remove it from there. If that domain no longer exists, remove it from the console.")
        else:
            why = (f"{here} doesn't list {b.host} as a domain controller (it was already removed, or never was one). "
                   "Remove it from the console.")
        checks = [{"id": "found", "label": f"Domain controller of {here}", "state": "fail", "detail": why}]
        return checks, {"name": (rec or {}).get("name") or b.host, "host": b.host, "mode": "forget",
                        "forget": {"dc_id": (rec or {}).get("id"), "domain": other or here}}
    others = [d for d in ov["dcs"] if d is not dc]
    rec = _dc_record_for(dc["host"], ad.dc)
    facts.update(name=dc["name"], host=dc["host"], site=dc["site"], reachable=dc["reachable"], type=rec.get("type", "samba"),
                 configured=rec.get("id") is not None)
    session_host = (ad.info.get("dns_host") or ad.dc["host"]).lower()

    if rec.get("type") == "windows":
        _check(checks, "type", "Samba DC", "fail", "This is a Windows DC: demote it with Uninstall-ADDSDomainController "
                                                   "(or Server Manager), or for a dead one use ntdsutil metadata cleanup.")
    if not others:
        _check(checks, "last", "Other DCs remain", "fail", "This is the only domain controller: removing it would destroy the domain.")
    else:
        up = [d for d in others if d["reachable"]]
        _check(checks, "last", "Other DCs remain", "ok" if up else "fail",
               f"{len(others)} other DC(s), {len(up)} reachable: {', '.join(d['name'] for d in others)}" if up
               else "None of the other DCs answers. Fix that first.")
    if dc["host"].lower() == session_host:
        _check(checks, "session", "Console is using another DC", "fail",
               f"The console is signed in through {dc['name']}. Pick another DC in the header (DC menu) and sign in again.")
    else:
        _check(checks, "session", "Console is using another DC", "ok", f"Changes go through {ad.info.get('dns_host') or ad.dc['host']}")
    if dc["roles"]:
        _check(checks, "roles", "Holds no operations master roles", "fail",
               f"It holds: {', '.join(ROLE_INFO[r][0] for r in dc['roles'])}. Move them first in Domain > Role migration.")
    else:
        _check(checks, "roles", "Holds no operations master roles", "ok", "No FSMO or DNS partition roles")
    if dc["gc"]:
        gcs = [d for d in others if d["gc"]]
        _check(checks, "gc", "Another global catalog remains", "ok" if gcs else "fail",
               f"Other GCs: {', '.join(d['name'] for d in gcs)}" if gcs else "It's the only global catalog. Make another DC a GC first "
               "(Replication > Topology & settings).")

    user, pw, dn = _join_creds(ad)
    udn = _user_dn(ad, user, dn)
    _check(checks, "creds", "Permission", "ok" if udn and _is_domain_admin(ad, udn) else "fail",
           f"Runs as {user} (Domain Admins)" if udn and _is_domain_admin(ad, udn) else f"{user} isn't a Domain Admin")

    # how: demote on the DC itself, or metadata cleanup from another DC
    if dc["reachable"]:
        facts["mode"] = "demote"
        ssh = (rec.get("ssh") or {}).get("enabled") and rec.get("id")
        if not ssh:
            _check(checks, "how", "Demote on the server", "fail",
                   f"{dc['name']} is online but has no SSH in Settings > Domain controllers. Add SSH, or run "
                   "'samba-tool domain demote -U Administrator' on it yourself.")
        else:
            try:
                with Remote(rec) as r:
                    r.require_root("Demoting it")
                    st = r.run("command -v samba-tool >/dev/null && echo tool; [ -d /run/systemd/system ] && echo systemd; id -u")["stdout"]
                if "tool" not in st:
                    raise RemoteError("samba-tool isn't installed there")
                facts["systemd"] = "systemd" in st
                _check(checks, "how", "Demote on the server", "ok",
                       f"Online: 'samba-tool domain demote' runs on {dc['name']} over SSH and hands its changes to "
                       f"{ad.info.get('dns_host') or ad.dc['host']}"
                       + (". Its AD database and Samba config are then deleted so the server can be reused." if b.clean_server
                          else ". Samba is stopped; its files stay on the server."))
            except RemoteError as e:
                _check(checks, "how", "Demote on the server", "fail", f"SSH to {dc['name']} failed: {e.message}")
    else:
        facts["mode"] = "dead"
        via = next((d for d in others if d["reachable"] and d["host"].lower() == session_host), None) or \
            next((d for d in others if d["reachable"]), None)
        vrec = _dc_record_for(via["host"], ad.dc) if via else {}
        if via and vrec.get("id") and (vrec.get("ssh") or {}).get("enabled") and vrec.get("type") != "windows":
            facts["via"] = via["host"]
            _check(checks, "how", "Clean up from another DC", "warn",
                   f"{dc['name']} doesn't answer, so it's removed as a dead DC from {via['name']} "
                   "('samba-tool domain demote --remove-other-dead-server'). Never switch it back on afterwards: "
                   "reinstall the server instead.")
        else:
            _check(checks, "how", "Clean up from another DC", "fail",
                   f"{dc['name']} doesn't answer, and removing a dead DC needs SSH to another Samba DC.")

    # what else is affected
    if rec.get("id"):
        d = dcstore.get_dc(rec["id"])
        _check(checks, "console", "Console settings", "warn" if d.get("default") else "ok",
               "It's the console's default DC: another DC of the domain becomes the default." if d.get("default")
               else "It will be removed from Settings > Domain controllers.")
    return checks, facts


@router.post("/preflight")
def preflight(b: RemoveIn, ad: AD = Depends(ad_dep)):
    checks, facts = _preflight(ad, b)
    return {"ok": not any(c["state"] == "fail" for c in checks), "checks": checks, "facts": facts}


def remove_empty_server_objects(ad: AD, name: str) -> int:
    """Delete CN=<name> server objects in Sites that no longer have NTDS Settings (left by a demote)."""
    n = 0
    for srv in ad.search("CN=Sites," + ad.info["config_nc"], f"(&(objectClass=server)(cn={adutil.escape_filter(name)}))", attrs=["1.1"]):
        if ad.search(srv["dn"], "(objectClass=nTDSDSA)", attrs=["1.1"]):
            continue  # still a DC
        try:
            ad.delete(srv["dn"], recursive=True)
            n += 1
        except LdapError:
            pass
    return n


# ------------------------------------------------------------------ DNS cleanup (LDAP, as the user)
def _dns_cleanup(ad: AD, name: str, fqdn: str, guid: str, keep_ips: set) -> list[str]:
    from .domain import _zone_bases
    fq = fqdn.lower().rstrip(".")
    short = name.lower()
    nodes = []
    for _, base in _zone_bases(ad):
        try:
            nodes += ad.search(base, "(objectClass=dnsNode)", attrs=["name", "dnsRecord", "dNSTombstoned"], limit=100000)
        except LdapError:
            continue
    # the DC's own addresses (A/AAAA of its host name in its domain zone)
    ips = set()
    for n in nodes:
        zone = adutil.rdn_value(adutil.parent_dn(n["dn"])).lower()
        if (adutil.first(n, "name") or "").lower() == short and fq.endswith("." + zone):
            for v in n["attributes"].get("dnsRecord", []):
                r = dnsrecord.decode(base64.b64decode(v["$binary"]))
                if r["type"] in ("A", "AAAA"):
                    ips.add(r["value"])
    ips -= keep_ips
    removed = []
    for n in nodes:
        if adutil.first(n, "dNSTombstoned") == "TRUE":
            continue
        nname = (adutil.first(n, "name") or "")
        zone = adutil.rdn_value(adutil.parent_dn(n["dn"]))
        keep, drop = [], []
        for v in n["attributes"].get("dnsRecord", []):
            r = dnsrecord.decode(base64.b64decode(v["$binary"]))
            val = str(r["value"]).lower().rstrip(".")
            target = val.split()[-1].rstrip(".") if val else ""
            if r["type"] == "SOA":
                keep.append(v)
            elif r["type"] in ("A", "AAAA") and (val in ips or (nname.lower() == short and fq.endswith("." + zone.lower()))):
                drop.append(f"{r['type']} {nname}.{zone} → {r['value']}")
            elif r["type"] in ("SRV", "NS", "CNAME", "PTR") and target == fq:
                drop.append(f"{r['type']} {nname}.{zone} → {r['value']}")
            else:
                keep.append(v)
        if guid and nname.lower() == guid.lower() and not drop:  # <ntds guid>._msdcs CNAME
            drop.append(f"node {nname}.{zone}")
            keep = []
        if not drop:
            continue
        if keep:
            ad.modify(n["dn"], {"dnsRecord": ("replace", keep)})
        else:
            ad.delete(n["dn"])
        removed += drop
    return removed


# ------------------------------------------------------------------ job
def _run(job, session, b: RemoveIn, facts: dict):
    from .replication import _dc_record_for, topology
    from .sysvolrepl import disable_on, installed_on
    ad = None
    try:
        ad = open_ad(session)
        ad.session = session
        user, pw, _ = _join_creds(ad)
        name, host = facts["name"], facts["host"]
        rec = _dc_record_for(host, ad.dc)
        topo = topology(ad)
        me = next((d for d in topo["dcs"] if (d["host"] or "").lower() == host.lower()), None)
        guid = ""
        if me:
            g = ad.get(me["ntds_dn"], ["objectGUID"])
            guid = str(adutil.first(g, "objectGUID") or "").strip("{}") if g else ""
        session_host = ad.info.get("dns_host") or ad.dc["host"]

        # 1. demote / metadata cleanup
        with _Step(job, "demote") as s:
            forced = False
            if facts["mode"] == "demote":
                with Remote(rec) as r:
                    # Demote asks the partner DC to pull this DC's last changes, which needs the partner to have an
                    # inbound link from it. A recently joined DC may not have one until the KCC runs (every 15 min),
                    # so run the KCC on both first.
                    for h in (session_host, host):
                        kcmd, kstdin = samba_tool_cmd(f"drs kcc {shlex.quote(h)}", user, pw)
                        s.run(r, kcmd, kstdin, timeout=180)
                    time.sleep(2)
                    s.say(f"Checking that {session_host} can pull {name}'s last changes…")
                    ok, res = _outbound_ok(r, session_host, host, ad.base, user, pw, step=s)
                    _log(s, res)
                    if not ok:
                        if not b.force:
                            raise RemoteError(
                                f"{session_host.split('.')[0].upper()} can't pull changes from {name}, so {name} can't hand over "
                                "its last changes and Samba won't demote it. Usual causes: it was re-added under a name that was "
                                "in use within the last 10 hours (the other DCs still hold Kerberos tickets for the old one: restart "
                                f"Samba on {session_host.split('.')[0].upper()}), blocked RPC ports (135, 49152-65535) or DNS. Fix that "
                                f"and retry, or tick 'Remove it even if it can't hand over its changes' (changes made only on {name} are lost).")
                        forced = True
                    if not forced:
                        cmd, stdin = samba_tool_cmd(f"domain demote --server={shlex.quote(session_host)}", user, pw)
                        s["detail"] = f"samba-tool domain demote --server={session_host} on {name}"
                        res = s.run(r, cmd, stdin, timeout=1800)
                if forced:
                    # stop it, then remove it as a dead DC from the partner
                    with Remote(rec) as r:
                        s.run(r, ("systemctl disable --now samba-ad-dc >/dev/null 2>&1; " if facts.get("systemd") else CONTAINER_OFF)
                                      + "pkill -x samba; sleep 2; pkill -9 -x samba; true", timeout=120)
                    prec = _dc_record_for(session_host, ad.dc)
                    if not prec.get("id") or not (prec.get("ssh") or {}).get("enabled"):
                        raise RemoteError(f"{name} was stopped, but removing it as a dead DC needs SSH to {session_host}. "
                                          "Add it in Settings > Domain controllers and run the removal again.")
                    cmd, stdin = samba_tool_cmd(f"domain demote --remove-other-dead-server={shlex.quote(name)} "
                                                f"-H ldap://{shlex.quote(session_host)}", user, pw)
                    s["detail"] = f"Forced: stopped {name}, then samba-tool domain demote --remove-other-dead-server on {session_host}"
                    with Remote(prec) as r:
                        res = s.run(r, cmd, stdin, timeout=1800)
            else:
                vrec = _dc_record_for(facts["via"], ad.dc)
                cmd, stdin = samba_tool_cmd(f"domain demote --remove-other-dead-server={shlex.quote(name)} "
                                            f"-H ldap://{shlex.quote(facts['via'])}", user, pw)
                s["detail"] = f"samba-tool domain demote --remove-other-dead-server={name} on {facts['via']}"
                with Remote(vrec) as r:
                    res = s.run(r, cmd, stdin, timeout=1800)
            _log(s, res)
            if res["code"] != 0:
                tail = (res["stderr"] or res["stdout"]).strip().splitlines()
                raise RemoteError("Removal failed: " + " ".join(tail[-4:])[-800:])
            s["detail"] = f"{name} was removed from Active Directory" + (
                f" (forced: stopped, then removed as a dead DC from {session_host}; changes made only on it were lost)" if forced
                else " (demoted on the server)" if facts["mode"] == "demote" else f" (dead-DC cleanup on {facts['via']})")
            if forced:
                s["state"] = "warn"
            # demote leaves the (now empty) server object in Sites, as Windows does; remove it
            n = remove_empty_server_objects(ad, name)
            if n:
                s["detail"] += "; removed its empty entry in Sites"

        # 2. SYSVOL replication: remove the job from it (if it's online) and its key from the PDC
        with _Step(job, "sysvolrepl") as s:
            online = facts["mode"] == "demote"
            if online and not installed_on(rec):
                r = disable_on(ad, host, withdraw_only=True)  # nothing on the DC; still make sure the PDC has no key
                s["detail"] = "Wasn't set up on it" + ("; no key left on the PDC" if r.get("key_withdrawn") else "")
            else:
                r = disable_on(ad, host, withdraw_only=not online)
                s["detail"] = ("Removed the pull job" if online else "The DC is offline; nothing to remove there") + \
                              ("; withdrew its key from the PDC" if r.get("key_withdrawn") else "")

        # 3. the server itself
        if facts["mode"] != "demote":
            _skip(job, "server", "The server is offline. Don't switch it back on: reinstall it before reusing it.")
        else:
            with _Step(job, "server") as s:
                ts = dt.datetime.now().strftime("%Y%m%d%H%M%S")
                stop = ("systemctl disable --now samba-ad-dc >/dev/null 2>&1; " if facts.get("systemd") else CONTAINER_OFF) + \
                       "pkill -x samba; sleep 2; pkill -9 -x samba; true"
                with Remote(rec) as r:
                    s.run(r, stop, timeout=120)
                    if b.clean_server:
                        clean = (
                            f"[ -f /etc/samba/smb.conf ] && mv /etc/samba/smb.conf /etc/samba/smb.conf.adac-removed-{ts}; "
                            # the demoted DC's databases (incl. password hashes) are stale: delete them
                            "find /var/lib/samba -mindepth 1 -maxdepth 1 ! -name '.*' -exec rm -rf {} +; "
                            "mkdir -p /var/lib/samba/private /var/lib/samba/sysvol /var/lib/samba/bind-dns && chmod 700 /var/lib/samba/private; "
                            "find /var/cache/samba -mindepth 1 -delete 2>/dev/null; "
                            # DNS and Kerberos as before the join (backups made when the console added it), if any
                            "b=$(ls -1 /etc/resolv.conf.adac-* 2>/dev/null | head -n 1); [ -n \"$b\" ] && cat \"$b\" > /etc/resolv.conf; "
                            "k=$(ls -1 /etc/krb5.conf.adac-* 2>/dev/null | head -n 1); [ -n \"$k\" ] && cp -p \"$k\" /etc/krb5.conf; "
                            "if [ -d /run/systemd/system ]; then systemctl unmask smbd nmbd winbind >/dev/null 2>&1; "
                            "rm -f /etc/systemd/resolved.conf.d/adac-samba-dc.conf; systemctl try-restart systemd-resolved >/dev/null 2>&1; fi; true")
                        s.run(r, clean, timeout=300, show="(clean-up: move smb.conf aside, delete the AD database, restore DNS/Kerberos settings)")
                        s["detail"] = ("Samba stopped and disabled; its AD database and config were deleted (smb.conf kept as "
                                       f"smb.conf.adac-removed-{ts}); DNS settings restored. The server can be joined again.")
                    else:
                        s["detail"] = "Samba stopped and disabled. Its files are still on the server (stale; delete them before reusing it)."
                if (rec.get("docker") or {}).get("container"):
                    c = rec["docker"]["container"]
                    s["detail"] += (f" The empty container is still there. To delete it, on {rec['docker']['host']}: docker rm -f {c}; "
                                    f"docker volume rm $(docker volume ls -q --filter name=^{c}_)")
                # demote turns the DC's account into a workstation account; with the server wiped it's an orphan
                # (and would block joining the server again under the same name)
                if b.clean_server:
                    acct = ad.search(ad.base, f"(&(objectClass=computer)(sAMAccountName={adutil.escape_filter(name)}$))",
                                     attrs=["userAccountControl"])
                    for a in acct:
                        if int(adutil.first(a, "userAccountControl", 0) or 0) & 0x2000:
                            continue  # still a DC account: demote didn't finish replicating; leave it
                        ad.delete(a["dn"], recursive=True)
                        s["detail"] += f" Deleted the leftover computer account {name}$."

        # 4. DNS records still pointing at it
        with _Step(job, "dns") as s:
            keep = set()
            for d in topo["dcs"]:
                if (d["host"] or "").lower() != host.lower():
                    try:
                        import socket
                        keep.update(i[4][0] for i in socket.getaddrinfo(d["host"], None))
                    except OSError:
                        pass
            removed = _dns_cleanup(ad, name, host, guid, keep)
            s["detail"] = (f"Removed {len(removed)} record(s): " + "; ".join(removed[:8]) + (" …" if len(removed) > 8 else "")
                           if removed else "No records left that point at it")
            s["log"] = "\n".join(removed)

        # 5. console
        with _Step(job, "console") as s:
            gone = []
            entry = dcstore.match_host(host)
            for d in dcstore.list_dcs():
                if entry and d["id"] == entry["id"]:
                    was_default = d.get("default")
                    db.doc_delete("dcs", d["id"])
                    gone.append(d["name"])
                    if was_default:
                        nxt = next((x for x in dcstore.list_dcs() if x.get("domain", "").lower() == (d.get("domain") or "").lower()), None)
                        if nxt:
                            nxt["default"] = True
                            dcstore.save_dc(nxt)
            s["detail"] = f"Removed {', '.join(gone)} from Settings > Domain controllers" if gone else "It wasn't configured in the console"

        # 6. verify; let the remaining DCs' KCC drop their replication links to it now instead of within 15 min
        with _Step(job, "verify") as s:
            kcc = []
            for d in topology(ad)["dcs"]:
                h = d["host"] or ""
                if not h or h.lower() == host.lower():
                    continue
                drec = _dc_record_for(h, ad.dc)
                if drec.get("type") == "windows" or not drec.get("id") or not (drec.get("ssh") or {}).get("enabled"):
                    continue
                try:
                    with Remote(drec) as r:
                        cmd, stdin = samba_tool_cmd(f"drs kcc {shlex.quote(h)}", user, pw)
                        if s.run(r, cmd, stdin, timeout=180)["code"] == 0:
                            kcc.append(d["name"])
                except RemoteError:
                    pass
            still = True
            for _ in range(20):
                still = any((d["host"] or "").lower() == host.lower() for d in topology(ad)["dcs"])
                comp = ad.search(ad.base, f"(&(objectClass=computer)(sAMAccountName={adutil.escape_filter(name)}$)"
                                          "(userAccountControl:1.2.840.113556.1.4.803:=8192))", attrs=["1.1"])
                if not still and not comp:
                    break
                time.sleep(3)
            if still:
                s["state"] = "warn"
                s["detail"] = f"{session_host} still lists {name}; it should disappear once replication catches up"
            else:
                s["detail"] = f"{session_host} no longer lists {name} as a domain controller"
            if kcc:
                s["detail"] += f". Recalculated replication links on {', '.join(kcc)} (KCC)."
        removed = db.get_setting("removed_dcs") or {}
        removed[name.lower()] = time.time()
        db.set_setting("removed_dcs", {k: v for k, v in removed.items() if time.time() - v < 86400})
        job["state"] = "done"
        job["result"] = {"name": name, "host": host}
        job_say(job, f"Finished: {name} is no longer a domain controller")
        audit(ad, "replication.remove_dc", host, True, {"mode": facts["mode"], "clean": b.clean_server,
                                                        "steps": {x["id"]: x["state"] for x in job["steps"]}})
    except Exception as e:  # noqa: BLE001
        job["state"] = "failed"
        job["error"] = getattr(e, "message", None) or getattr(e, "detail", None) or str(e)
        job_say(job, f"Stopped: {job['error']}")
        for x in job["steps"]:
            if x["state"] == "pending":
                x["state"] = "skipped"
        try:
            if ad:
                audit(ad, "replication.remove_dc", b.host, False, {"error": job["error"]})
        except Exception:  # noqa: BLE001
            pass
    finally:
        job["finished"] = time.time()
        if ad:
            try:
                ad.close()
            except Exception:  # noqa: BLE001
                pass


class ForgetIn(BaseModel):
    dc_id: int


@router.post("/forget")
def forget(b: ForgetIn, ad: AD = Depends(ad_dep)):
    """Remove a DC from the console's configuration only (Active Directory isn't touched)."""
    d = dcstore.get_dc(b.dc_id)
    if not d:
        raise HTTPException(404, "Not configured in the console")
    if d["id"] == ad.dc.get("id"):
        raise HTTPException(409, "The console is signed in through this DC. Switch to another DC first.")
    if len(dcstore.list_dcs()) <= 1:
        raise HTTPException(400, "It's the only DC configured in the console")
    db.doc_delete("dcs", d["id"])
    if d.get("default"):
        nxt = next((x for x in dcstore.list_dcs() if (x.get("domain") or "").lower() == (d.get("domain") or "").lower()), None) \
            or next(iter(dcstore.list_dcs()), None)
        if nxt:
            nxt["default"] = True
            dcstore.save_dc(nxt)
    s = db.get_setting("sysvol_repl") or {}
    if s.pop(d["host"].lower(), None) is not None:
        db.set_setting("sysvol_repl", s)
    audit(ad, "replication.forget_dc", d["host"], True, {"name": d["name"], "domain": d.get("domain")})
    return {"ok": True, "name": d["name"]}


@router.post("/start")
def start(b: RemoveIn, ad: AD = Depends(ad_dep)):
    with _jlock:
        if any(j["state"] == "running" for j in JOBS.values()):
            raise HTTPException(409, "Another domain controller job is running; wait for it to finish")
    checks, facts = _preflight(ad, b)
    bad = [c for c in checks if c["state"] == "fail"]
    if bad:
        raise HTTPException(409, "Checks failed: " + "; ".join(f"{c['label']}: {c['detail']}" for c in bad))
    if b.confirm.strip().lower() != facts["name"].lower():
        raise HTTPException(400, f"Type the DC's name ({facts['name']}) to confirm")
    job = _new_job(ad.session.actor, f"Remove {facts['name']} from {ad.info['domain'].lower()}", STEPS, kind="remove")
    audit(ad, "replication.remove_dc.start", facts["host"], True, {"mode": facts["mode"], "clean": b.clean_server})
    threading.Thread(target=_run, args=(job, ad.session, b, facts), daemon=True, name=f"remove-dc-{job['id']}").start()
    return {"job": job["id"]}
