"""Replication: status, topology, settings and logs.

Status is read over LDAP as the signed-in user, without SSH: every DC keeps its
inbound replication state per partition in the non-replicated repsFrom attribute
on each naming-context head (what repadmin /showrepl and samba-tool drs showrepl
display). We bind to each DC in turn and decode those blobs.

Topology and settings (sites, site links, NTDS Settings options, connection
objects) live in the configuration partition and are edited over LDAP too.
"Replicate now" and DC log files need SSH to the destination DC.
"""
import datetime as dt
import struct
import uuid
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException, Request
from ldap3 import BASE
from pydantic import BaseModel

from .. import adutil, db, dcstore
from ..ldapconn import AD, LdapError
from ..remote import Remote, RemoteError
from ..sessions import ad_dep, audit, open_ad_on

router = APIRouter(prefix="/api/replication", tags=["replication"])

# nTDSDSA options (repadmin /options)
DSA_OPTIONS = {"IS_GC": 0x1, "DISABLE_INBOUND_REPL": 0x2, "DISABLE_OUTBOUND_REPL": 0x4, "DISABLE_NTDSCONN_XLATE": 0x8}
# siteLink options
SITELINK_USE_NOTIFY, SITELINK_TWOWAY_SYNC, SITELINK_DISABLE_COMPRESSION = 0x1, 0x2, 0x4
# nTDSConnection options
CONN_IS_GENERATED, CONN_TWOWAY_SYNC, CONN_OVERRIDE_NOTIFY, CONN_USE_NOTIFY = 0x1, 0x2, 0x4, 0x8
# DRS replica flags worth showing
REPLICA_FLAGS = {0x10: "WRITEABLE", 0x20: "SYNC_ON_STARTUP", 0x40: "DO_SCHEDULED_SYNCS", 0x200000: "NEVER_SYNCED",
                 0x80000: "TWO_WAY_SYNC", 0x200: "DISABLE_INBOUND_REPL_PERIODIC", 0x800: "CRITICAL_ONLY"}

WERR = {
    0: "Success", 5: "Access is denied", 64: "The network connection to the source DC was lost",
    53: "The network path to the source DC was not found", 58: "The specified server cannot perform the requested operation",
    1256: "The remote system is not available", 1722: "The RPC server is unavailable",
    1727: "The remote procedure call failed and did not execute", 1753: "No more endpoints available from the endpoint mapper",
    1818: "The remote procedure call was cancelled", 1908: "Could not find the domain controller for this domain",
    8418: "The replication operation failed because of a schema mismatch",
    8439: "The distinguished name specified for this replication operation is invalid",
    8440: "The naming context specified for this replication operation is invalid",
    8442: "The replication system encountered an internal error", 8446: "The replication operation failed to allocate memory",
    8451: "The replication operation encountered a database error",
    8453: "Replication access was denied", 8456: "The source server is currently rejecting replication requests",
    8457: "The destination server is currently rejecting replication requests",
    8464: "Synchronization attempt failed because the destination DC is currently waiting to synchronize new partial attributes from source",
    8477: "The replication request has been posted; waiting for reply", 8524: "The DSA operation is unable to proceed because of a DNS lookup failure",
    8545: "Replication update could not be applied because either the source or the destination has not yet received information regarding a recent cross-domain move operation",
    8606: "Insufficient attributes were given to create an object (lingering objects)",
    8614: "The directory service cannot replicate with this server because the time since the last replication with this server has exceeded the tombstone lifetime",
}


# ------------------------------------------------------------------ decoding
def _nttime_1sec(v: int):
    if not v:
        return None
    try:
        return (dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=v)).isoformat()
    except OverflowError:
        return None


def decode_reps_from(b: bytes) -> dict:
    """Decode a repsFrom/repsTo value (REPS_FROM_TO blob, MS-DRSR 5.164 / Samba drsblobs.idl)."""
    version = struct.unpack_from("<I", b, 0)[0]
    if version not in (1, 2) or len(b) < 8 + 200:
        return {"version": version, "undecodable": True}
    o = 8
    failures = struct.unpack_from("<I", b, o + 4)[0]
    last_success, last_attempt = struct.unpack_from("<QQ", b, o + 8)
    result, other_off, other_len, flags = struct.unpack_from("<IIII", b, o + 24)
    _tmp_usn, _res_usn, highest_usn = struct.unpack_from("<QQQ", b, o + 128)
    src_guid = str(uuid.UUID(bytes_le=b[o + 152:o + 168]))
    inv_id = str(uuid.UUID(bytes_le=b[o + 168:o + 184]))
    transport = str(uuid.UUID(bytes_le=b[o + 184:o + 200]))
    dns = ""
    try:
        p = o + other_off
        if version == 1:
            n = struct.unpack_from("<I", b, p)[0]
            dns = b[p + 4:p + 4 + n].split(b"\0")[0].decode("ascii", "replace")
        else:  # v2: dns_name1 (ascii) then dns_name2
            n = struct.unpack_from("<I", b, p + 4)[0]
            dns = b[p + 8:p + 8 + n].split(b"\0")[0].decode("ascii", "replace")
    except (struct.error, IndexError):
        pass
    return {
        "version": version, "consecutive_failures": failures,
        "last_success": _nttime_1sec(last_success), "last_attempt": _nttime_1sec(last_attempt),
        "result": result, "result_text": WERR.get(result, f"Windows error {result} (0x{result:X})"),
        "flags": [n for bit, n in REPLICA_FLAGS.items() if flags & bit], "highest_usn": highest_usn,
        "source_dsa_guid": src_guid, "source_invocation_id": inv_id,
        "transport": "RPC (IP)" if transport == "00000000-0000-0000-0000-000000000000" else transport,
        "source_dns": dns,
    }


def _raw_values(ad: AD, dn: str, attr: str) -> list:
    ok = ad.conn.search(dn, "(objectClass=*)", BASE, attributes=[attr])
    if not ok or not ad.conn.response:
        return []
    return ad.conn.response[0].get("raw_attributes", {}).get(attr) or []


# ------------------------------------------------------------------ topology
def _rdn(dn):
    return adutil.rdn_value(dn)


def topology(ad: AD) -> dict:
    cfg = ad.info["config_nc"]
    sites_dn = "CN=Sites," + cfg
    sites, servers = {}, []
    for s in ad.search(sites_dn, "(objectClass=site)", attrs=["name", "description", "location"], scope="one"):
        sites[s["dn"].lower()] = {"dn": s["dn"], "name": adutil.first(s, "name"), "description": adutil.first(s, "description", ""),
                                  "options": 0, "istg": "", "subnets": []}
    for st in ad.search(sites_dn, "(objectClass=nTDSSiteSettings)", attrs=["options", "interSiteTopologyGenerator"]):
        site = sites.get(adutil.parent_dn(st["dn"]).lower())
        if site:
            site["options"] = int(adutil.first(st, "options", 0) or 0)
            istg = adutil.first(st, "interSiteTopologyGenerator", "")
            site["istg"] = _rdn(adutil.parent_dn(istg)) if istg else ""
    for sn in ad.search("CN=Subnets," + sites_dn, "(objectClass=subnet)", attrs=["name", "siteObject"], scope="one"):
        site = sites.get((adutil.first(sn, "siteObject", "") or "").lower())
        if site:
            site["subnets"].append(adutil.first(sn, "name"))
    by_guid = {}
    for d in ad.search(sites_dn, "(objectClass=nTDSDSA)", attrs=["objectGUID", "invocationId", "options",
                                                                 "msDS-HasMasterNCs", "hasMasterNCs", "msDS-hasFullReplicaNCs",
                                                                 "whenCreated"]):
        server_dn = adutil.parent_dn(d["dn"])
        site_dn = adutil.parent_dn(adutil.parent_dn(server_dn))
        srv = ad.get(server_dn, ["dNSHostName", "serverReference", "name"]) or {"attributes": {}}
        opts = int(adutil.first(d, "options", 0) or 0)
        row = {
            "ntds_dn": d["dn"], "server_dn": server_dn, "name": adutil.first(srv, "name") or _rdn(server_dn),
            "host": adutil.first(srv, "dNSHostName", ""), "site": _rdn(site_dn), "site_dn": site_dn,
            "guid": adutil.first(d, "objectGUID"), "invocation_id": adutil.first(d, "invocationId"),
            "options": opts, "flags": {k: bool(opts & v) for k, v in DSA_OPTIONS.items()},
            "partitions": sorted(set(d["attributes"].get("msDS-HasMasterNCs", []) + d["attributes"].get("hasMasterNCs", []))),
            "connections": [],
        }
        servers.append(row)
        by_guid[(row["guid"] or "").lower()] = row
    by_server = {s["server_dn"].lower(): s for s in servers}
    for c in ad.search(sites_dn, "(objectClass=nTDSConnection)", attrs=["name", "fromServer", "enabledConnection",
                                                                        "options", "whenCreated", "transportType"]):
        dest = by_server.get(adutil.parent_dn(adutil.parent_dn(c["dn"])).lower())
        if not dest:
            continue
        frm = adutil.first(c, "fromServer", "")
        src = by_server.get(adutil.parent_dn(frm).lower()) if frm else None
        opts = int(adutil.first(c, "options", 0) or 0)
        dest["connections"].append({
            "dn": c["dn"], "name": adutil.first(c, "name"), "from": src["name"] if src else _rdn(adutil.parent_dn(frm)),
            "from_site": src["site"] if src else "", "enabled": adutil.first(c, "enabledConnection", "TRUE") == "TRUE",
            "auto_generated": bool(opts & CONN_IS_GENERATED), "options": opts,
            "transport": "SMTP" if "SMTP" in (adutil.first(c, "transportType", "") or "") else "IP",
        })
    links = []
    for l in ad.search("CN=Inter-Site Transports," + sites_dn, "(objectClass=siteLink)",
                       attrs=["name", "cost", "replInterval", "siteList", "options", "description", "schedule"]):
        opts = int(adutil.first(l, "options", 0) or 0)
        links.append({"dn": l["dn"], "name": adutil.first(l, "name"), "transport": _rdn(adutil.parent_dn(l["dn"])),
                      "cost": int(adutil.first(l, "cost", 100) or 100),
                      "interval": int(adutil.first(l, "replInterval", 180) or 180),
                      "sites": [_rdn(x) for x in l["attributes"].get("siteList", [])],
                      "change_notification": bool(opts & SITELINK_USE_NOTIFY), "options": opts,
                      "description": adutil.first(l, "description", ""), "has_schedule": bool(l["attributes"].get("schedule"))})
    return {"sites": list(sites.values()), "dcs": sorted(servers, key=lambda x: (x["site"], x["name"])),
            "site_links": links, "by_guid": by_guid}


# ------------------------------------------------------------------ status
def _dc_record_for(host: str, template: dict) -> dict:
    """The console's config for a DC found in AD, or one derived from the session DC's LDAP settings."""
    found = dcstore.match_host(host, dcstore.list_dcs(False))
    if found:
        return found
    rec ={k: template.get(k) for k in ("port", "use_ssl", "start_tls", "verify_tls", "ca_cert", "type", "domain")}
    rec.update({"id": None, "name": host.split(".")[0].upper(), "host": host, "ssh": {"enabled": False}})
    return rec


def _inbound(session, dc_rec: dict, names: dict, ad_host: str = "") -> dict:
    out = {"dc": dc_rec["name"], "host": ad_host or dc_rec["host"], "configured": dc_rec.get("id") is not None,
           "dc_id": dc_rec.get("id"), "ssh": bool((dc_rec.get("ssh") or {}).get("enabled")),
           "ok": False, "error": None, "partners": []}
    try:
        ad = open_ad_on(session, dc_rec)
    except Exception as e:
        out["error"] = getattr(e, "message", str(e))
        return out
    try:
        ncs = ad.rootdse(["namingContexts"])["attributes"].get("namingContexts", [])
        for nc in ncs:
            for raw in _raw_values(ad, nc, "repsFrom"):
                r = decode_reps_from(raw)
                src = names.get((r.get("source_dsa_guid") or "").lower())
                r.update({"partition": nc, "source": src["name"] if src else (r.get("source_dns") or "?"),
                          "source_site": src["site"] if src else "", "source_host": src["host"] if src else ""})
                out["partners"].append(r)
        out["ok"] = True
    except LdapError as e:
        out["error"] = e.message
    finally:
        ad.close()
    return out


# What to do about the common replication errors (repadmin / samba-tool report these codes).
ADVICE = {
    8524: "The destination DC can't resolve the source DC's <guid>._msdcs DNS alias. Make sure both DCs use AD DNS "
          "servers and that the source DC's CNAME exists in the _msdcs zone.",
    1722: "The source DC can't be reached over RPC. Check that it is running and that the firewall between the DCs "
          "allows TCP 135 and the dynamic RPC ports (49152-65535).",
    64: "The connection to the source DC dropped: it is probably down, restarting or unreachable. Check that it is "
        "running and that the network between the DCs is up.",
    53: "The source DC's name resolves but it can't be reached: check that it is running and the firewall between the DCs.",
    1256: "The source DC is unreachable over the network. Check that it is running and reachable from the destination DC.",
    1753: "The RPC endpoint mapper on the source DC has no replication endpoint: the directory service may be stopped there.",
    1727: "The RPC call failed: usually a network or firewall problem between the two DCs.",
    1818: "The RPC call timed out. Check the network path and the load on the source DC.",
    5: "Access denied. Check that the DCs' clocks are within 5 minutes of each other (Kerberos) and that their computer "
       "account passwords / secure channel are intact.",
    8453: "Replication access was denied. Check the clocks (Kerberos), the DCs' computer accounts and the "
          "'Replicating Directory Changes' permissions on the partition.",
    8456: "The source DC has outbound replication disabled (Topology & settings > DC options).",
    8457: "The destination DC has inbound replication disabled (Topology & settings > DC options).",
    8614: "This DC was out of contact for longer than the tombstone lifetime. It should be demoted and re-joined "
          "rather than forced back into replication.",
    8606: "Lingering objects were found. Remove them (repadmin /removelingeringobjects) before replication resumes.",
    8418: "Schema mismatch: the schema partition has to replicate first. It usually resolves itself after the next cycle.",
    1908: "No domain controller could be found: check the domain's DNS SRV records.",
}
SEVERITY = {"failing": 5, "stale": 4, "unknown": 3, "slow": 2, "pending": 1, "ok": 0}


def _friendly_conn_error(msg: str, host: str) -> str:
    m = (msg or "").lower()
    if "invalid server address" in m or "name or service not known" in m or "cannot reach" in m or "timed out" in m:
        return f"{host} can't be resolved or reached from this console (is it running?)"
    return msg


def _site_interval(topo, site_a: str, site_b: str) -> int:
    """Expected replication interval in minutes between two sites (site link with the lowest cost)."""
    if not site_a or not site_b or site_a == site_b:
        return 0
    best = None
    for l in topo["site_links"]:
        if site_a in l["sites"] and site_b in l["sites"] and (best is None or l["cost"] < best["cost"]):
            best = l
    return best["interval"] if best else 180


def _health(link: dict, interval_min: int) -> tuple:
    """(state, short reason). Intra-site links normally succeed at least hourly (periodic sync)."""
    if link["result"] or link["consecutive_failures"]:
        return "failing", f"{link['consecutive_failures']} failed attempt(s): {link['result_text']}"
    if link["delta_seconds"] is None:
        return "pending", "Has not replicated yet (normal for a newly added DC or partition)"
    warn = max(2 * interval_min, 120) * 60
    if link["delta_seconds"] > 24 * 3600:
        return "stale", "No successful replication in over a day"
    if link["delta_seconds"] > warn:
        return "slow", f"Last success is older than expected ({warn // 60} min)"
    return "ok", "Healthy"


@router.get("/status")
def status(request: Request, ad: AD = Depends(ad_dep)):
    topo = topology(ad)
    names = topo["by_guid"]
    site_of = {d["name"]: d["site"] for d in topo["dcs"]}
    targets = [(s["host"], _dc_record_for(s["host"], ad.dc)) for s in topo["dcs"] if s["host"]]
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(targets)))) as ex:
        results = list(ex.map(lambda t: _inbound(ad.session, t[1], names, t[0]), targets))
    now = dt.datetime.now(dt.timezone.utc)
    links = []
    for r in results:
        for p in r["partners"]:
            ls = dt.datetime.fromisoformat(p["last_success"]) if p.get("last_success") else None
            p["delta_seconds"] = int((now - ls).total_seconds()) if ls else None
            link = {"destination": r["dc"], "destination_host": r["host"], **p}
            link["health"], link["reason"] = _health(link, _site_interval(topo, site_of.get(r["dc"], ""), p.get("source_site", "")))
            link["advice"] = ADVICE.get(p["result"]) if p["result"] else None
            links.append(link)

    # one row per replication path (destination <- source), worst partition wins
    pairs = {}
    for l in links:
        k = (l["destination"], l["source"])
        pr = pairs.setdefault(k, {"destination": l["destination"], "source": l["source"], "source_site": l.get("source_site", ""),
                                  "destination_site": site_of.get(l["destination"], ""), "source_host": l.get("source_host") or l.get("source_dns"),
                                  "health": "ok", "reason": "Healthy", "partitions": [], "oldest_delta_seconds": 0,
                                  "newest_success": None, "advice": None})
        pr["partitions"].append(l)
        if SEVERITY[l["health"]] > SEVERITY[pr["health"]]:
            pr["health"], pr["reason"], pr["advice"] = l["health"], l["reason"], l["advice"]
        if l["delta_seconds"] is not None:
            pr["oldest_delta_seconds"] = max(pr["oldest_delta_seconds"], l["delta_seconds"])
            if not pr["newest_success"] or l["last_success"] > pr["newest_success"]:
                pr["newest_success"] = l["last_success"]
    # paths into a DC we couldn't read: show them (from its connection objects) as unknown instead of hiding them
    for r in results:
        if r["ok"]:
            continue
        r["error"] = _friendly_conn_error(r["error"], r["host"])
        dc_topo = next((d for d in topo["dcs"] if d["host"].lower() == r["host"].lower()), None)
        for c in (dc_topo or {}).get("connections", []):
            k = (r["dc"], c["from"])
            if k not in pairs:
                pairs[k] = {"destination": r["dc"], "source": c["from"], "source_site": c.get("from_site", ""),
                            "destination_site": site_of.get(r["dc"], ""), "source_host": "", "health": "unknown",
                            "reason": f"Can't read {r['dc']}", "partitions": [], "oldest_delta_seconds": 0,
                            "newest_success": None, "advice": None}
    pair_list = sorted(pairs.values(), key=lambda p: (-SEVERITY[p["health"]], p["destination"], p["source"]))
    for p in pair_list:
        p["ok_partitions"] = sum(1 for x in p["partitions"] if x["health"] in ("ok", "pending"))

    # plain-language verdict
    problems = []
    for r in results:
        if not r["ok"]:
            problems.append({"severity": "error", "title": f"Couldn't read {r['dc']} ({r['host']})",
                             "detail": r["error"] or "", "advice": "Its inbound replication is unknown. Check that the DC is "
                             "running and reachable on the LDAP port from this console."})
    by_source = {}
    for p in pair_list:
        by_source.setdefault(p["source"], []).append(p)
    for src, ps in by_source.items():  # every DC failing to pull from one source -> the source is the problem
        if len(ps) > 1 and all(p["health"] == "failing" for p in ps):
            problems.append({"severity": "error", "title": f"No DC can replicate from {src}",
                             "detail": ps[0]["reason"], "advice": ps[0]["advice"] or f"{src} is probably down or unreachable."})
    for p in pair_list:
        if p["health"] in ("failing", "stale") and not (len(by_source[p["source"]]) > 1 and all(x["health"] == "failing" for x in by_source[p["source"]])):
            problems.append({"severity": "error" if p["health"] == "failing" else "warning",
                             "title": f"{p['destination']} isn't receiving changes from {p['source']}",
                             "detail": p["reason"], "advice": p["advice"]})
        elif p["health"] == "slow":
            problems.append({"severity": "warning", "title": f"{p['destination']} ← {p['source']} is behind",
                             "detail": p["reason"], "advice": "Replication works but is slower than expected; check the site link schedule and the network."})
    errors = sum(1 for x in problems if x["severity"] == "error")
    if len(results) < 2:
        verdict = {"state": "info", "headline": "Only one domain controller: nothing to replicate with yet."}
    elif errors:
        verdict = {"state": "error", "headline": f"Replication has {errors} problem{'s' if errors != 1 else ''} that need attention."}
    elif problems:
        verdict = {"state": "warning", "headline": "Replication is working, with warnings."}
    elif any(p["health"] == "pending" for p in pair_list):
        verdict = {"state": "success", "headline": "Replication is healthy. Some paths haven't needed to replicate yet."}
    else:
        verdict = {"state": "success", "headline": f"Replication is healthy across all {len(results)} domain controllers."}
    return {"verdict": verdict, "problems": problems, "pairs": pair_list, "dcs": results, "links": links,
            "summary": {"dcs": len(results), "reachable": sum(1 for r in results if r["ok"]),
                        "paths": len(pair_list), "paths_ok": sum(1 for p in pair_list if p["health"] in ("ok", "pending")),
                        "links": len(links), "failing": sum(1 for l in links if l["health"] == "failing"),
                        "largest_delta_seconds": max((l["delta_seconds"] or 0 for l in links), default=0)},
            "checked": now.isoformat()}


# ------------------------------------------------------------------ end-to-end test
CANARY_RDN = "CN=ADAC Replication Canary"


@router.post("/test")
def replication_test(request: Request, ad: AD = Depends(ad_dep)):
    """Write a unique value to a small canary object on the connected DC and time how long it
    takes to show up on every other DC (read over LDAP as you). Proves replication end to end."""
    import time
    dn = f"{CANARY_RDN},CN=System,{ad.base}"
    token = f"replication test {uuid.uuid4()} from {ad.dc['host']} at {dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}"
    if ad.get(dn, ["1.1"]):
        ad.modify(dn, {"description": ("replace", [token])})
    else:
        ad.add(dn, ["container"], {"description": token,
                                   "adminDescription": "Used by Directory Admin Center's replication test. Safe to delete."})
    started = time.time()
    topo = topology(ad)
    here = (ad.info.get("dns_host") or ad.dc["host"]).lower()
    others = [(s["host"], _dc_record_for(s["host"], ad.dc)) for s in topo["dcs"]
              if s["host"] and s["host"].lower() not in (here, ad.dc["host"].lower())]
    timeout = 120

    def poll(item):
        ad_host, rec = item
        out = {"dc": rec["name"], "host": ad_host, "seconds": None, "error": None}
        try:
            other = open_ad_on(ad.session, rec)
        except Exception as e:
            out["error"] = _friendly_conn_error(getattr(e, "message", str(e)), rec["host"])
            return out
        try:
            while time.time() - started < timeout:
                e = other.get(dn, ["description"])
                if e and adutil.first(e, "description") == token:
                    out["seconds"] = round(time.time() - started, 1)
                    return out
                time.sleep(1)
            out["error"] = f"The change had not arrived after {timeout} s"
        except LdapError as e:
            out["error"] = e.message
        finally:
            other.close()
        return out

    with ThreadPoolExecutor(max_workers=min(8, max(1, len(others)))) as ex:
        results = list(ex.map(poll, others))
    ok = all(r["seconds"] is not None for r in results)
    audit(ad, "replication.test", ad.dc["host"], ok, {"results": results})
    return {"source": ad.dc["name"], "source_host": ad.dc["host"], "canary": dn, "ok": ok, "results": results,
            "timeout": timeout}


@router.get("/topology")
def get_topology(ad: AD = Depends(ad_dep)):
    t = topology(ad)
    t.pop("by_guid", None)
    configured = dcstore.list_dcs()
    for s in t["dcs"]:
        c = dcstore.match_host(s["host"], configured)
        s["configured"] = bool(c)
        s["dc_id"] = c["id"] if c else None
        s["ssh"] = bool(c and c["ssh"].get("enabled"))
    return t


# ------------------------------------------------------------------ settings (LDAP)
class DsaOptionsIn(BaseModel):
    ntds_dn: str
    flags: dict  # {"IS_GC": bool, "DISABLE_INBOUND_REPL": bool, "DISABLE_OUTBOUND_REPL": bool}


@router.post("/dc-options")
def set_dc_options(body: DsaOptionsIn, ad: AD = Depends(ad_dep)):
    if not body.ntds_dn.lower().startswith("cn=ntds settings,"):
        raise HTTPException(400, "Not an NTDS Settings object")
    e = ad.get(body.ntds_dn, ["options"])
    if not e:
        raise HTTPException(404, "NTDS Settings not found")
    opts = int(adutil.first(e, "options", 0) or 0)
    for k, on in body.flags.items():
        if k not in DSA_OPTIONS or k == "DISABLE_NTDSCONN_XLATE":
            raise HTTPException(400, f"Unsupported option {k}")
        opts = opts | DSA_OPTIONS[k] if on else opts & ~DSA_OPTIONS[k]
    ad.modify(body.ntds_dn, {"options": ("replace", [str(opts)])})
    audit(ad, "replication.dc_options", body.ntds_dn, True, body.flags)
    return {"ok": True, "options": opts}


class SiteLinkIn(BaseModel):
    dn: str
    cost: int
    interval: int
    change_notification: bool
    description: str = ""


@router.post("/site-link")
def set_site_link(body: SiteLinkIn, ad: AD = Depends(ad_dep)):
    if "cn=inter-site transports," not in body.dn.lower():
        raise HTTPException(400, "Not a site link")
    if not 1 <= body.cost <= 32767:
        raise HTTPException(400, "Cost must be between 1 and 32767")
    if not 15 <= body.interval <= 10080 or body.interval % 15:
        raise HTTPException(400, "Replication interval must be 15-10080 minutes, in steps of 15")
    e = ad.get(body.dn, ["options"])
    if not e:
        raise HTTPException(404, "Site link not found")
    opts = int(adutil.first(e, "options", 0) or 0)
    opts = opts | SITELINK_USE_NOTIFY if body.change_notification else opts & ~SITELINK_USE_NOTIFY
    ad.modify(body.dn, {"cost": ("replace", [str(body.cost)]), "replInterval": ("replace", [str(body.interval)]),
                        "options": ("replace", [str(opts)]),
                        "description": ("replace", [body.description] if body.description else [])})
    audit(ad, "replication.site_link", body.dn, True, body.dict())
    return {"ok": True}


class ConnectionIn(BaseModel):
    dn: str
    enabled: bool


@router.post("/connection")
def set_connection(body: ConnectionIn, ad: AD = Depends(ad_dep)):
    if "cn=ntds settings," not in body.dn.lower():
        raise HTTPException(400, "Not a connection object")
    ad.modify(body.dn, {"enabledConnection": ("replace", ["TRUE" if body.enabled else "FALSE"])})
    audit(ad, "replication.connection", body.dn, True, {"enabled": body.enabled})
    return {"ok": True}


# ------------------------------------------------------------------ actions / logs (SSH on the DC)
def _dc_or_404(dc_id: int):
    dc = dcstore.get_dc(dc_id)
    if not dc:
        raise HTTPException(404, "Domain controller is not configured in the console")
    if not dc["ssh"].get("enabled"):
        raise HTTPException(409, f"SSH is not configured for {dc['name']} (Settings > Domain controllers)")
    return dc


class ReplicateIn(BaseModel):
    dc_id: int                # destination DC (must have SSH)
    source_host: str          # source DC DNS name
    partition: str
    dest_host: str = ""       # destination's name in AD (the console entry may hold an IP address)


@router.post("/replicate")
def replicate_now(body: ReplicateIn, request: Request, ad: AD = Depends(ad_dep)):
    from ..remote import samba_tool_cmd
    dc = _dc_or_404(body.dc_id)
    dest = dc["host"]
    if body.dest_host and (m := dcstore.match_host(body.dest_host)) and m["id"] == dc["id"]:
        dest = body.dest_host
    s = ad.session
    user, pw = ((s.upn or s.username), s.password()) if s.kind == "ad" else (None, None)
    import shlex
    try:
        with Remote(dc) as r:
            if r.windows:
                res = r.ps_check(f"repadmin /replicate {dest} {body.source_host} \"{body.partition}\"")
            else:
                if not user:
                    raise HTTPException(400, "Replicate now on Samba runs samba-tool as you; local users can't use it")
                cmd, stdin = samba_tool_cmd(
                    f"drs replicate {shlex.quote(dest)} {shlex.quote(body.source_host)} {shlex.quote(body.partition)}",
                    user, pw)
                res = r.check(cmd, stdin, timeout=600)
    except RemoteError as e:
        audit(ad, "replication.replicate", f"{body.source_host} -> {dest}", False, {"partition": body.partition, "error": e.message})
        raise HTTPException(e.status, e.message)
    audit(ad, "replication.replicate", f"{body.source_host} -> {dest}", True, {"partition": body.partition})
    return {"ok": True, "output": (res.get("stdout") or "") + (res.get("stderr") or "")}


class KccIn(BaseModel):
    dc_id: int
    dest_host: str = ""       # the DC's name in AD (the console entry may hold an IP address)


@router.post("/kcc")
def run_kcc(body: KccIn, ad: AD = Depends(ad_dep)):
    from ..remote import samba_tool_cmd
    import shlex
    dc = _dc_or_404(body.dc_id)
    dest = dc["host"]
    if body.dest_host and (m := dcstore.match_host(body.dest_host)) and m["id"] == dc["id"]:
        dest = body.dest_host
    s = ad.session
    try:
        with Remote(dc) as r:
            if r.windows:
                res = r.ps_check(f"repadmin /kcc {dest}")
            else:
                cmd, stdin = samba_tool_cmd(f"drs kcc {shlex.quote(dest)}", s.upn or s.username, s.password())
                res = r.check(cmd, stdin, timeout=300)
    except RemoteError as e:
        raise HTTPException(e.status, e.message)
    audit(ad, "replication.kcc", dest, True)
    return {"ok": True, "output": (res.get("stdout") or "") + (res.get("stderr") or "")}


@router.get("/logs")
def logs(request: Request, dc_id: int | None = None, hours: int = 24, ad: AD = Depends(ad_dep)):
    """Console audit entries about replication, plus the DC's own replication log lines over SSH."""
    hours = max(1, min(hours, 24 * 14))
    import time
    since = time.time() - hours * 3600
    audit_rows = [dict(r) for r in db.query(
        "SELECT ts, actor, dc, action, target, success, details FROM audit "
        "WHERE ts >= ? AND (action LIKE 'replication.%' OR action LIKE 'dc.replicate%') ORDER BY id DESC LIMIT 500", (since,))]
    out = {"audit": audit_rows, "dc_log": None, "dc_log_source": None, "dc_log_error": None}
    if dc_id is None:
        return out
    dc = dcstore.get_dc(dc_id)
    if not dc or not dc["ssh"].get("enabled"):
        out["dc_log_error"] = "SSH is not configured for this DC, so its own log can't be read. Status above comes from LDAP."
        return out
    try:
        with Remote(dc) as r:
            if r.windows:
                ps = (f"$s=(Get-Date).AddHours(-{hours}); Get-WinEvent -FilterHashtable @{{LogName='Directory Service','DFS Replication';StartTime=$s}} "
                      "-MaxEvents 400 -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -match 'Replication|DFSR|NTDS KCC|NTDS Replication' } | "
                      "ForEach-Object { '{0:u} [{1}] {2} {3}: {4}' -f $_.TimeCreated,$_.LevelDisplayName,$_.ProviderName,$_.Id,($_.Message -split \"`n\")[0] }")
                res = r.ps_check(ps)
                out["dc_log_source"] = "Windows event logs: Directory Service, DFS Replication"
            else:
                pattern = "drs|repl|kcc|dreplsrv|getncchanges|DsReplica"
                res = r.run(
                    f"(journalctl -u samba-ad-dc -u samba --since '-{hours}h' --no-pager 2>/dev/null; "
                    f"find /var/log/samba -maxdepth 1 -type f -name 'log.*' -mmin -{hours * 60} -exec tail -n 4000 {{}} + 2>/dev/null) "
                    f"| grep -iE '{pattern}' | tail -n 400")
                out["dc_log_source"] = "samba logs (journalctl / /var/log/samba), filtered for replication"
            out["dc_log"] = res.get("stdout", "")
            if r.windows:
                raw = r.ps_check("repadmin /showrepl")
            elif ad.session.kind == "ad":
                from ..remote import samba_tool_cmd
                cmd, stdin = samba_tool_cmd("drs showrepl", ad.session.upn or ad.session.username, ad.session.password())
                raw = r.run(cmd, stdin)
            else:
                raw = {"stdout": ""}
            out["showrepl"] = (raw.get("stdout") or "")[:60000]
    except RemoteError as e:
        out["dc_log_error"] = e.message
    return out
