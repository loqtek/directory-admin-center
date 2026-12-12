"""Role migration: move the FSMO (operations master) roles from one DC to another, with
pre-flight checks, transfer or seize, verification and a post-move checklist. Also removes
the leftovers of a DC that is gone for good (Samba, via samba-tool over SSH).

Transfer = both DCs online, the old holder hands the role over (rootDSE become* operation on
the target, like ntdsutil / samba-tool fsmo transfer). Seize = the old holder is permanently
offline; the target takes the role by rewriting fSMORoleOwner. A seized-from DC must never
come back online.
"""
import datetime as dt
import shlex
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException
from ldap3 import MODIFY_REPLACE
from pydantic import BaseModel

from .. import adutil, dcstore, db
from ..ldapconn import AD, LdapError
from ..remote import Remote, RemoteError, samba_tool_cmd
from ..sessions import ad_dep, audit, open_ad_on
from .domain import fsmo_holders
from .replication import _dc_record_for, _inbound, topology

router = APIRouter(prefix="/api/roles", tags=["roles"])

ROLE_ORDER = ["schema", "naming", "rid", "pdc", "infrastructure", "domaindns", "forestdns"]
ROLE_INFO = {
    "schema": ("Schema master", "forest", "schema"),
    "naming": ("Domain naming master", "forest", "configuration"),
    "rid": ("RID master", "domain", "domain"),
    "pdc": ("PDC emulator", "domain", "domain"),
    "infrastructure": ("Infrastructure master", "domain", "domain"),
    "domaindns": ("DomainDnsZones master", "domain", "domaindnszones"),
    "forestdns": ("ForestDnsZones master", "forest", "forestdnszones"),
}
BECOME = {"rid": "becomeRidMaster", "pdc": "becomePdc", "infrastructure": "becomeInfrastructureMaster",
          "schema": "becomeSchemaMaster", "naming": "becomeDomainMaster"}


def _server_host(ad: AD, ntds_dn: str) -> str:
    if not ntds_dn or "\\0ADEL:" in ntds_dn:
        return ""
    e = ad.get(adutil.parent_dn(ntds_dn), ["dNSHostName"])
    return adutil.first(e, "dNSHostName", "") if e else ""


def _holders(ad: AD) -> dict:
    out = {}
    for role, h in fsmo_holders(ad).items():
        out[role] = {"role": role, "label": ROLE_INFO[role][0], "scope": ROLE_INFO[role][1], "server": h["server"],
                     "owner_dn": h["owner_dn"], "host": _server_host(ad, h["owner_dn"]), "object": h["object"],
                     "deleted": "\\0ADEL:" in (h["owner_dn"] or "")}
    return out


def _probe(ad: AD, host: str) -> dict:
    t0 = dt.datetime.now()
    try:
        other = open_ad_on(ad.session, _dc_record_for(host, ad.dc))
        root = other.rootdse(["currentTime", "dsServiceName", "isSynchronized"])["attributes"]
        other.close()
        cur = (root.get("currentTime") or [""])[0]
        return {"host": host, "ok": True, "ms": int((dt.datetime.now() - t0).total_seconds() * 1000),
                "time": adutil.gentime_to_iso(cur) if cur else None, "ntds": (root.get("dsServiceName") or [""])[0],
                "synchronized": (root.get("isSynchronized") or [""])[0] == "TRUE"}
    except Exception as e:  # noqa: BLE001
        return {"host": host, "ok": False, "error": getattr(e, "message", str(e))}


def _view(ad: AD, host: str):
    """{role: owner NTDS DN} as seen by one DC, plus its own NTDS DN."""
    try:
        other = open_ad_on(ad.session, _dc_record_for(host, ad.dc))
        try:
            own = adutil.first(other.rootdse(["dsServiceName"]), "dsServiceName")
            out = {}
            for r, h in fsmo_holders(other).items():
                e = other.get(h["object"], ["whenChanged"])
                out[r] = (h["owner_dn"], adutil.gentime_to_iso(adutil.first(e, "whenChanged", "")) if e else "")
            return host, own, out
        finally:
            other.close()
    except Exception:  # noqa: BLE001
        return host, None, None


def _consensus_holders(ad: AD, hosts: list) -> dict:
    """Role holders that don't depend on one DC's (possibly not yet replicated) view: a DC that
    claims a role in its own copy holds it. Two self-claims = a conflict (e.g. after a bad seize)."""
    base = _holders(ad)
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(hosts)))) as ex:
        views = [v for v in ex.map(lambda h: _view(ad, h), hosts) if v[2] is not None]
    now = dt.datetime.now(dt.timezone.utc)
    for role in ROLE_ORDER:
        # (owner, when the role object last changed on that DC), for DCs that claim the role themselves
        claims = sorted(((own, roles[role][1]) for _, own, roles in views if own and roles[role][0].lower() == own.lower()),
                        key=lambda c: c[1] or "", reverse=True)
        if not claims:
            continue
        newest = claims[0][0]
        if len({c[0].lower() for c in claims}) > 1:
            names = sorted({adutil.rdn_value(adutil.parent_dn(c[0])) for c in claims})
            age = (now - dt.datetime.fromisoformat(claims[0][1])).total_seconds() if claims[0][1] else 1e9
            # right after a move the old holder still claims the role until replication reaches it
            base[role]["settling" if age < 900 else "conflict"] = names
        if newest.lower() != base[role]["owner_dn"].lower():
            base[role].update(owner_dn=newest, server=adutil.rdn_value(adutil.parent_dn(newest)),
                              host=_server_host(ad, newest), deleted=False)
    return base


@router.get("/overview")
def overview(ad: AD = Depends(ad_dep)):
    topo = topology(ad)
    hosts = [d["host"] for d in topo["dcs"] if d["host"]]
    holders = _consensus_holders(ad, hosts)
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(hosts)))) as ex:
        probes = {p["host"].lower(): p for p in ex.map(lambda h: _probe(ad, h), hosts)}
    ro = {e["dn"].lower() for e in ad.search("CN=Sites," + ad.info["config_nc"], "(objectClass=nTDSDSARO)", attrs=["1.1"])}
    dcs = []
    for d in topo["dcs"]:
        rec = _dc_record_for(d["host"], ad.dc)
        dcs.append({"name": d["name"], "host": d["host"], "site": d["site"], "gc": d["flags"]["IS_GC"],
                    "rodc": d["ntds_dn"].lower() in ro, "ntds_dn": d["ntds_dn"],
                    "reachable": probes.get((d["host"] or "").lower(), {}).get("ok", False),
                    "error": probes.get((d["host"] or "").lower(), {}).get("error"),
                    "configured": rec.get("id") is not None, "dc_id": rec.get("id"), "type": rec.get("type"),
                    "ssh": bool((rec.get("ssh") or {}).get("enabled")),
                    "roles": [r for r in ROLE_ORDER if holders[r]["owner_dn"].lower() == d["ntds_dn"].lower()]})
    return {"holders": [holders[r] for r in ROLE_ORDER], "dcs": dcs}


# ------------------------------------------------------------------ pre-flight
class PlanIn(BaseModel):
    target: str               # DNS host name of the DC that should hold the roles
    roles: list[str] = ROLE_ORDER
    mode: str = "transfer"    # transfer | seize
    force: bool = False       # proceed despite warnings (never despite blocking failures)


def _check(cid, name, state, detail, advice=None, blocking=None):
    return {"id": cid, "name": name, "state": state, "detail": detail, "advice": advice,
            "blocking": state == "fail" if blocking is None else blocking}


def preflight_checks(ad: AD, body: PlanIn) -> dict:
    roles = [r for r in ROLE_ORDER if r in body.roles]
    if not roles:
        raise HTTPException(400, "Choose at least one role")
    if body.mode not in ("transfer", "seize"):
        raise HTTPException(400, "mode must be transfer or seize")
    ov = overview(ad)
    target = next((d for d in ov["dcs"] if d["host"].lower() == body.target.lower()), None)
    if not target:
        raise HTTPException(400, f"{body.target} is not a domain controller of this domain")
    holders = {h["role"]: h for h in ov["holders"]}
    checks = []
    moving = [r for r in roles if holders[r]["owner_dn"].lower() != target["ntds_dn"].lower()]

    # 1. target
    if target["reachable"]:
        checks.append(_check("target", f"{target['name']} is reachable", "ok", f"Answered over LDAP as you ({target['host']})."))
    else:
        checks.append(_check("target", f"{target['name']} is reachable", "fail", target["error"] or "No answer",
                             "The target must be online and reachable from this console."))
    if target["rodc"]:
        checks.append(_check("rodc", "Target is a writable DC", "fail", f"{target['name']} is a read-only DC.",
                             "Operations master roles can only be held by writable DCs."))
    if not moving:
        checks.append(_check("nothing", "Roles to move", "warn", f"{target['name']} already holds all selected roles.", blocking=False))

    # 2. current holders
    holder_hosts = sorted({holders[r]["host"] for r in moving if holders[r]["host"]})
    by_host = {d["host"].lower(): d for d in ov["dcs"]}
    for h in holder_hosts:
        d = by_host.get(h.lower())
        up = bool(d and d["reachable"])
        held = ", ".join(ROLE_INFO[r][0] for r in moving if holders[r]["host"] == h)
        if body.mode == "transfer":
            checks.append(_check(f"holder:{h}", f"Current holder {d['name'] if d else h} is online", "ok" if up else "fail",
                                 f"Holds: {held}." + ("" if up else f" Not reachable: {(d or {}).get('error') or 'no answer'}."),
                                 None if up else "A transfer needs the current holder online. If it is gone for good, "
                                 "choose 'Seize' instead (and never bring it back)."))
        else:
            checks.append(_check(f"holder:{h}", f"Current holder {d['name'] if d else h} is offline", "fail" if up else "ok",
                                 f"Holds: {held}." + (" It is ONLINE." if up else " Not reachable from here."),
                                 "Seizing from an online holder leaves two DCs believing they own the role. "
                                 "Use 'Transfer' while it is online." if up else
                                 "Make sure it is really gone (powered off or permanently broken) and will never be "
                                 "reconnected. If it comes back, it must be wiped, not restarted."))
    for r in roles:
        if holders[r].get("conflict"):
            checks.append(_check(f"conflict:{r}", f"{ROLE_INFO[r][0]} has one owner", "warn",
                                 f"More than one DC claims it: {', '.join(holders[r]['conflict'])}.",
                                 "Usually the result of a seize while the old holder was still running. Moving the role "
                                 "to one DC now resolves it once replication catches up.", blocking=False))
    for r in moving:
        if holders[r]["deleted"] or not holders[r]["host"]:
            checks.append(_check(f"orphan:{r}", f"{ROLE_INFO[r][0]} owner", "warn",
                                 "The role points at a DC that no longer exists.", "Only seizing can fix this.", blocking=False))

    if target["reachable"]:
        # 3. target replication health for the partitions the roles live in
        names = topology(ad)["by_guid"]
        inbound = _inbound(ad.session, _dc_record_for(target["host"], ad.dc), names, target["host"])
        parts = {ROLE_INFO[r][2] for r in moving}
        rel = [p for p in inbound["partners"] if any(_partition_kind(p["partition"], ad) == k for k in parts)]
        fails = [p for p in rel if p["consecutive_failures"] or p["result"]]
        now = dt.datetime.now(dt.timezone.utc)
        stale = [p for p in rel if not p["last_success"] or (now - dt.datetime.fromisoformat(p["last_success"])).total_seconds() > 3600]
        if not inbound["ok"]:
            checks.append(_check("repl", "Target's replication", "warn", inbound["error"] or "Could not read", blocking=False))
        elif fails:
            bad = fails[0]
            checks.append(_check("repl", "Target is replicating cleanly", "fail" if body.mode == "transfer" else "warn",
                                 f"{len(fails)} partition(s) failing, e.g. {bad['partition'].split(',')[0]} from {bad['source']}: {bad['result_text']}.",
                                 "Fix replication first (Replication > Status): the target must have the latest data before "
                                 "it takes over these roles.", blocking=body.mode == "transfer"))
        elif stale and body.mode == "transfer":
            checks.append(_check("repl", "Target is up to date", "warn",
                                 f"{len(stale)} partition(s) have not replicated in the last hour (or never).",
                                 "Run 'Replicate now' or the end-to-end test on the Replication page, then re-check.", blocking=False))
        else:
            checks.append(_check("repl", "Target is replicating cleanly", "ok",
                                 f"{len(rel)} relevant partition link(s), all recently successful." if rel else "No inbound partners found."))
        # 4. clock
        tp = _probe(ad, target["host"])
        if tp.get("time"):
            skew = abs((dt.datetime.fromisoformat(tp["time"]) - now).total_seconds())
            for h in holder_hosts:
                hp = _probe(ad, h)
                if hp.get("time"):
                    skew = max(skew, abs((dt.datetime.fromisoformat(tp["time"]) - dt.datetime.fromisoformat(hp["time"])).total_seconds()))
            state = "ok" if skew < 120 else "warn" if skew < 290 else "fail"
            checks.append(_check("time", "Clocks agree", state, f"Largest difference: {int(skew)} s.",
                                 None if state == "ok" else "Kerberos fails beyond 5 minutes. Fix NTP on the DCs first."))
        # 5. global catalog
        if not target["gc"] and ("pdc" in moving or "naming" in moving):
            checks.append(_check("gc", "Target is a global catalog", "warn",
                                 f"{target['name']} is not a GC.", "Recommended for the PDC emulator and domain naming master "
                                 "(Replication > Topology & settings > Global catalog).", blocking=False))
        # 6. SYSVOL (Samba: the PDC is the usual SYSVOL reference)
        if "pdc" in moving and target["type"] != "windows":
            try:
                from .sysvolsync import status as sysvol_status
                sv = sysvol_status(deep=False, reference=holders["pdc"]["host"] if by_host.get(holders["pdc"]["host"].lower(), {}).get("reachable") else target["host"], ad=ad)
                behind = [g["name"] for g in sv["gpos"] if any(c["host"].lower() == target["host"].lower() and c["state"] != "ok" for c in g["dcs"])]
                checks.append(_check("sysvol", "Target has current Group Policy files", "warn" if behind else "ok",
                                     (f"{len(behind)} GPO(s) differ on {target['name']}: {', '.join(behind[:4])}{'…' if len(behind) > 4 else ''}."
                                      if behind else "SYSVOL on the target matches."),
                                     "Samba doesn't replicate SYSVOL and the PDC emulator is where GPOs are edited. Sync "
                                     "SYSVOL to the target first (Group Policy > SYSVOL consistency)." if behind else None,
                                     blocking=False))
            except Exception as e:  # noqa: BLE001
                checks.append(_check("sysvol", "Target has current Group Policy files", "warn", f"Could not compare: {e}", blocking=False))

    blocking = [c for c in checks if c["state"] == "fail" and c["blocking"]]
    warnings = [c for c in checks if c["state"] == "warn"]
    return {"target": target, "roles": roles, "moving": moving, "mode": body.mode, "checks": checks,
            "can_proceed": not blocking and bool(moving), "needs_force": bool(warnings) and not blocking,
            "holders": [holders[r] for r in roles]}


def _partition_kind(nc: str, ad: AD) -> str:
    l = nc.lower()
    if l.startswith("cn=schema,"):
        return "schema"
    if l.startswith("cn=configuration,"):
        return "configuration"
    if l.startswith("dc=domaindnszones,"):
        return "domaindnszones"
    if l.startswith("dc=forestdnszones,"):
        return "forestdnszones"
    return "domain"


@router.post("/preflight")
def preflight(body: PlanIn, ad: AD = Depends(ad_dep)):
    return preflight_checks(ad, body)


# ------------------------------------------------------------------ move
class MoveIn(PlanIn):
    confirm: str = ""            # seize: must equal the target DC's name
    make_default: bool = False   # make the target the console's default DC afterwards


def _transfer_one(tad: AD, role: str):
    if role in ("domaindns", "forestdns"):
        ntds = adutil.first(tad.rootdse(["dsServiceName"]), "dsServiceName")
        tad.modify(fsmo_holders(tad)[role]["object"], {"fSMORoleOwner": ("replace", [ntds])})
        return
    value = b"1"
    if role == "pdc":
        tad.conn.search(tad.base, "(objectClass=*)", "BASE", attributes=["objectSid"])
        value = tad.conn.response[0]["raw_attributes"]["objectSid"][0]
    if not tad.conn.modify("", {BECOME[role]: [(MODIFY_REPLACE, [value])]}):
        raise LdapError(f"{tad.conn.result.get('description')}: {tad.conn.result.get('message')}")


def _seize_one(tad: AD, role: str):
    ntds = adutil.first(tad.rootdse(["dsServiceName"]), "dsServiceName")
    tad.modify(fsmo_holders(tad)[role]["object"], {"fSMORoleOwner": ("replace", [ntds])})


@router.post("/move")
def move(body: MoveIn, ad: AD = Depends(ad_dep)):
    pf = preflight_checks(ad, body)
    if not pf["can_proceed"]:
        raise HTTPException(409, "Pre-flight checks failed: " + "; ".join(c["name"] for c in pf["checks"] if c["state"] == "fail" and c["blocking"]))
    if pf["needs_force"] and not body.force:
        raise HTTPException(409, "There are warnings: review them and confirm to continue")
    target = pf["target"]
    if body.mode == "seize" and body.confirm.strip().lower() != target["name"].lower():
        raise HTTPException(400, f"To seize, type the target DC's name ({target['name']}) to confirm")
    rec = _dc_record_for(target["host"], ad.dc)
    tad = open_ad_on(ad.session, rec)
    steps = []
    try:
        ntds = adutil.first(tad.rootdse(["dsServiceName"]), "dsServiceName")
        for role in pf["moving"]:
            step = {"role": role, "label": ROLE_INFO[role][0], "ok": False, "method": body.mode, "error": None}
            try:
                if body.mode == "transfer":
                    try:
                        _transfer_one(tad, role)
                    except LdapError as e:
                        raise LdapError(f"Transfer failed: {e.message}")
                elif role in ("domaindns", "forestdns"):
                    _seize_one(tad, role)  # these two are always taken by rewriting fSMORoleOwner
                else:
                    try:  # a graceful transfer can still succeed if the holder answers after all
                        _transfer_one(tad, role)
                        step["method"] = "transfer"
                    except LdapError:
                        _seize_one(tad, role)
                owner = fsmo_holders(tad)[role]["owner_dn"]
                step["ok"] = owner.lower() == ntds.lower()
                if not step["ok"]:
                    step["error"] = f"Owner is still {adutil.rdn_value(adutil.parent_dn(owner))}"
            except LdapError as e:
                step["error"] = e.message
            audit(ad, f"roles.{body.mode}", role, step["ok"], {"to": target["host"], "error": step["error"], "method": step["method"]})
            steps.append(step)
    finally:
        tad.close()
    ok = all(s["ok"] for s in steps)
    default_set = False
    if ok and body.make_default and rec.get("id"):
        d = dcstore.get_dc(rec["id"])
        d["default"] = True
        dcstore.save_dc({**d, "ssh": {**d["ssh"], "password": "", "private_key": "", "passphrase": ""}})
        default_set = True
    after = []
    if any(s["role"] == "pdc" and s["ok"] for s in steps):
        after.append(f"Make {target['name']} the domain's authoritative time source: Windows `w32tm /config "
                     "/manualpeerlist:<ntp servers> /syncfromflags:manual /reliable:yes /update`; Samba: point chrony/ntpd "
                     "at external NTP servers and keep 'ntp signd socket directory' configured.")
        if target["type"] != "windows":
            after.append(f"Samba: {target['name']} is now the PDC emulator, so edit GPOs there and sync SYSVOL from it "
                         "(Group Policy > SYSVOL consistency, reference = PDC emulator).")
    if body.mode == "seize":
        after.append("The old holder must never be reconnected. Remove its leftovers with 'Remove a dead DC' below, "
                     "and update anything that pointed at it (DNS servers in DHCP, LDAP clients, NTP).")
    else:
        after.append("Point DHCP/clients' DNS servers and any LDAP-bound applications at the new DC if you plan to retire the old one.")
    if not default_set and rec.get("id") is None:
        after.append(f"{target['name']} isn't configured in this console yet: add it in Settings > Domain controllers.")
    now_holders = _consensus_holders(ad, [d["host"] for d in topology(ad)["dcs"] if d["host"]])
    return {"ok": ok, "target": target, "steps": steps, "default_set": default_set, "after": after,
            "holders": [now_holders[r] for r in ROLE_ORDER]}


# ------------------------------------------------------------------ remove a dead DC
class DeadIn(BaseModel):
    dead: str      # name of the DC that is gone for good (as shown in the overview)
    via: str       # host of a healthy Samba DC with SSH, where samba-tool runs
    confirm: str = ""


@router.post("/remove-dead-dc")
def remove_dead_dc(body: DeadIn, ad: AD = Depends(ad_dep)):
    ov = overview(ad)
    dead = next((d for d in ov["dcs"] if d["name"].lower() == body.dead.lower()), None)
    if not dead:
        raise HTTPException(404, f"{body.dead} is not a DC of this domain")
    if dead["reachable"]:
        raise HTTPException(409, f"{dead['name']} is still online. Demote it properly instead of removing it as dead.")
    if dead["roles"]:
        raise HTTPException(409, f"{dead['name']} still holds: {', '.join(ROLE_INFO[r][0] for r in dead['roles'])}. Seize them first.")
    if body.confirm.strip().lower() != dead["name"].lower():
        raise HTTPException(400, f"Type the dead DC's name ({dead['name']}) to confirm")
    rec = _dc_record_for(body.via, ad.dc)
    if rec.get("type") == "windows":
        raise HTTPException(400, "On Windows use 'ntdsutil metadata cleanup' or delete the DC in Active Directory Sites and Services.")
    if not rec.get("id") or not (rec.get("ssh") or {}).get("enabled"):
        raise HTTPException(409, f"Needs SSH to {body.via} (Settings > Domain controllers).")
    s = ad.session
    if s.kind != "ad":
        raise HTTPException(400, "Sign in with an AD admin account for this operation")
    try:
        with Remote(rec) as r:
            cmd, stdin = samba_tool_cmd(f"domain demote --remove-other-dead-server={shlex.quote(dead['name'])} "
                                        f"-H ldap://{shlex.quote(rec['host'])}", s.upn or s.username, s.password())
            res = r.check(cmd, stdin, timeout=900)
    except RemoteError as e:
        audit(ad, "roles.remove_dead_dc", dead["name"], False, {"via": body.via, "error": e.message})
        raise HTTPException(e.status, e.message)
    audit(ad, "roles.remove_dead_dc", dead["name"], True, {"via": body.via})
    for d in dcstore.list_dcs():  # drop it from the console too
        if d["host"].lower() == dead["host"].lower():
            db.doc_delete("dcs", d["id"])
    return {"ok": True, "output": (res.get("stdout") or "") + (res.get("stderr") or "")}
