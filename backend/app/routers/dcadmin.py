"""Domain controller operations over SSH: health, replication, configuration files
(smb.conf with testparm validation + reload), services, DNS writes, console."""
import csv
import io
import json
import shlex
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .. import adutil, dcstore
from ..ldapconn import AD, probe
from ..remote import Remote, RemoteError, samba_tool_cmd
from .. import permissions
from ..sessions import ad_dep, audit, get as get_session, service_account

router = APIRouter(prefix="/api/dcs", tags=["dc-admin"])


def _dc(dc_id: int):
    dc = dcstore.get_dc(dc_id)
    if not dc:
        raise HTTPException(404, "Unknown domain controller")
    return dc


def _creds(ad: AD):
    s = ad.session
    if s.kind == "ad":
        return s.upn or s.username, s.password()
    sa = service_account()
    return sa["username"], sa["password"]


def _remote(dc):
    try:
        return Remote(dc)
    except RemoteError as e:
        raise HTTPException(e.status, e.message)


@router.get("/health")
def health(request: Request):
    get_session(request)
    dcs = dcstore.list_dcs()

    def one(dc):
        p = probe(dc) if dc.get("enabled", True) else {"ok": False, "error": "disabled"}
        root = p.get("rootdse") or {}
        return {"id": dc["id"], "name": dc["name"], "host": dc["host"], "domain": dc["domain"], "type": dc["type"],
                "default": dc.get("default"), "enabled": dc.get("enabled", True), "ssh": dc["ssh"].get("enabled"),
                "ok": p["ok"], "error": p.get("error"), "latency_ms": p.get("latency_ms"),
                "usn": (root.get("highestCommittedUSN") or [None])[0],
                "synchronized": (root.get("isSynchronized") or [""])[0] == "TRUE",
                "gc": (root.get("isGlobalCatalogReady") or [""])[0] == "TRUE",
                "dns_host": (root.get("dnsHostName") or [""])[0],
                "ambiguous": dcstore.ambiguous(dc),
                "time": adutil.gentime_to_iso((root.get("currentTime") or [""])[0]),
                "dc_level": (root.get("domainControllerFunctionality") or [None])[0]}

    with ThreadPoolExecutor(max_workers=8) as ex:
        return list(ex.map(one, dcs))


@router.get("/{dc_id}/ssh-test")
def ssh_test(dc_id: int, request: Request):
    s = get_session(request)
    permissions.require(s, "dcs.manage")
    from .. import sshdiag
    dc = _dc(dc_id)
    if not dc["ssh"].get("enabled"):
        raise HTTPException(409, f"SSH is not enabled for {dc['name']} (Settings > Domain controllers)")
    res = sshdiag.diagnose(dc)
    if res["ok"] and not dc["ssh"].get("host_key"):
        with _remote(dc):  # first successful use: pin the host key (trust on first use)
            pass
    res["output"] = " · ".join(f"{s['name']}: {s['detail']}" for s in res["steps"])
    return res


# ------------------------------------------------------------------ replication
@router.get("/{dc_id}/replication")
def replication(dc_id: int, ad: AD = Depends(ad_dep)):
    dc = _dc(dc_id)
    user, pw = _creds(ad)
    with _remote(dc) as r:
        if r.windows:
            res = r.run("repadmin /showrepl * /csv", timeout=120, sudo=False)
            rows = list(csv.DictReader(io.StringIO(res["stdout"])))
            out = []
            for row in rows:
                out.append({"partner": row.get("Source DSA") or row.get("Source DC"),
                            "naming_context": row.get("Naming Context"),
                            "direction": "inbound", "last_success": row.get("Last Success Time"),
                            "last_attempt": row.get("Last Failure Time"),
                            "failures": int(row.get("Number of Failures") or 0),
                            "result": row.get("Last Failure Status") or "0"})
            return {"raw": res["stdout"], "links": out}
        cmd, stdin = samba_tool_cmd("drs showrepl --json", user, pw)
        res = r.run(cmd, stdin, timeout=120)
        if res["code"] != 0:
            cmd, stdin = samba_tool_cmd("drs showrepl", user, pw)
            res2 = r.run(cmd, stdin, timeout=120)
            return {"raw": res2["stdout"] + res2["stderr"], "links": []}
        try:
            j = json.loads(res["stdout"])
        except ValueError:
            return {"raw": res["stdout"], "links": []}
        out = []
        for direction, key in (("inbound", "repsFrom"), ("outbound", "repsTo")):
            for l in j.get(key, []):
                out.append({"partner": l.get("DSA"), "naming_context": l.get("NC dn"), "direction": direction,
                            "last_success": l.get("last success"), "last_attempt": l.get("last attempt"),
                            "failures": l.get("consecutive failures", 0), "result": l.get("is deleted") or
                            l.get("last attempt message") or ""})
        return {"raw": json.dumps(j, indent=2), "links": out, "summary": j.get("server")}


class ReplicateIn(BaseModel):
    source: str = ""  # source DC hostname; empty = sync all
    nc: str = ""


@router.post("/{dc_id}/replicate")
def replicate(dc_id: int, body: ReplicateIn, ad: AD = Depends(ad_dep)):
    dc = _dc(dc_id)
    user, pw = _creds(ad)
    nc = body.nc or ad.base
    with _remote(dc) as r:
        if r.windows:
            cmd = (f"repadmin /replicate {dc['host']} {body.source} \"{nc}\"" if body.source
                   else "repadmin /syncall /AdeP")
            res = r.run(cmd, timeout=300, sudo=False)
        else:
            if not body.source:
                raise HTTPException(400, "Choose a source DC")
            cmd, stdin = samba_tool_cmd(
                f"drs replicate {shlex.quote(dc['host'])} {shlex.quote(body.source)} {shlex.quote(nc)}", user, pw)
            res = r.run(cmd, stdin, timeout=300)
    ok = res["code"] == 0
    audit(ad, "dc.replicate", dc["name"], ok, {"source": body.source, "nc": nc, "output": res["stdout"][-500:]})
    return {"ok": ok, "output": res["stdout"] + res["stderr"]}


# ------------------------------------------------------------------ config files
def _allowed_files(dc):
    files = []
    if dc.get("type") == "samba":
        files.append(dc["ssh"].get("smb_conf_path") or "/etc/samba/smb.conf")
    files += [f for f in dc["ssh"].get("extra_files") or [] if f]
    return files


@router.get("/{dc_id}/files")
def files(dc_id: int, request: Request):
    permissions.require(get_session(request), "dcs.manage")
    return _allowed_files(_dc(dc_id))


@router.get("/{dc_id}/file")
def read_file(dc_id: int, path: str, request: Request):
    permissions.require(get_session(request), "dcs.manage")
    dc = _dc(dc_id)
    if path not in _allowed_files(dc):
        raise HTTPException(403, "File not in the editable list for this DC (add it in Settings)")
    with _remote(dc) as r:
        try:
            data = r.read_file(path)
        except RemoteError as e:
            raise HTTPException(e.status, e.message)
        backups = []
        if not r.windows:
            res = r.run(f"ls -1t {shlex.quote(path)}.bak.* 2>/dev/null | head -20")
            backups = [x for x in res["stdout"].splitlines() if x]
    return {"path": path, "content": data.decode("utf-8", "replace"), "backups": backups,
            "is_smb_conf": path == (dc["ssh"].get("smb_conf_path") or "/etc/samba/smb.conf") and dc["type"] == "samba"}


class FileIn(BaseModel):
    path: str
    content: str
    reload: bool = True
    validate_only: bool = False


@router.post("/{dc_id}/file/validate")
def validate_file(dc_id: int, body: FileIn, request: Request):
    permissions.require(get_session(request), "dcs.manage")
    dc = _dc(dc_id)
    with _remote(dc) as r:
        return _testparm(r, body.content)


def _testparm(r: Remote, content: str):
    res = r.run("t=$(mktemp) && cat > \"$t\" && testparm -s --suppress-prompt \"$t\" 2>&1; rc=$?; rm -f \"$t\"; exit $rc",
                content.encode())
    out = res["stdout"] + res["stderr"]
    bad = res["code"] != 0 or "Error loading services" in out or "Unknown parameter" in out \
        or "Ignoring unknown parameter" in out
    return {"ok": not bad, "output": out}


@router.put("/{dc_id}/file")
def write_file(dc_id: int, body: FileIn, request: Request):
    s = get_session(request)
    permissions.require(s, "dcs.manage")
    dc = _dc(dc_id)
    if body.path not in _allowed_files(dc):
        raise HTTPException(403, "File not in the editable list for this DC")
    is_smb = dc["type"] == "samba" and body.path == (dc["ssh"].get("smb_conf_path") or "/etc/samba/smb.conf")
    with _remote(dc) as r:
        result = {"ok": True, "validation": None, "reload": None}
        if is_smb:
            v = _testparm(r, body.content)
            result["validation"] = v
            if not v["ok"]:
                audit(s, "dc.file_write", f"{dc['name']}:{body.path}", False, {"error": "testparm failed"})
                raise HTTPException(400, "testparm rejected the configuration:\n" + v["output"][-3000:])
        try:
            r.write_config(body.path, body.content.encode())
        except RemoteError as e:
            audit(s, "dc.file_write", f"{dc['name']}:{body.path}", False, {"error": e.message})
            raise HTTPException(e.status, e.message)
        if is_smb and body.reload:
            rr = r.root("reload")
            result["reload"] = {"ok": rr["code"] == 0, "output": rr["stdout"] + rr["stderr"]}
    audit(s, "dc.file_write", f"{dc['name']}:{body.path}", True, {"reloaded": body.reload and is_smb})
    return result


class RestoreIn(BaseModel):
    path: str
    backup: str


@router.post("/{dc_id}/file/restore")
def restore_file(dc_id: int, body: RestoreIn, request: Request):
    s = get_session(request)
    permissions.require(s, "dcs.manage")
    dc = _dc(dc_id)
    if body.path not in _allowed_files(dc) or not body.backup.startswith(body.path + ".bak."):
        raise HTTPException(403, "Invalid backup")
    with _remote(dc) as r:
        try:
            r.restore_config(body.path, body.backup)
        except RemoteError as e:
            audit(s, "dc.file_restore", f"{dc['name']}:{body.path}", False, {"backup": body.backup, "error": e.message})
            raise HTTPException(e.status, e.message)
    audit(s, "dc.file_restore", f"{dc['name']}:{body.path}", True, {"backup": body.backup})
    return {"ok": True}


# ------------------------------------------------------------------ services
SAMBA_SERVICES = ["samba-ad-dc", "samba", "smbd", "winbind", "chronyd", "ntp", "bind9", "named"]
WIN_SERVICES = ["NTDS", "DNS", "Netlogon", "kdc", "DFSR", "W32Time", "ADWS", "IsmServ"]


@router.get("/{dc_id}/services")
def services(dc_id: int, request: Request):
    permissions.require(get_session(request), "dcs.manage")
    dc = _dc(dc_id)
    with _remote(dc) as r:
        if r.windows:
            res = r.powershell("Get-Service " + ",".join(WIN_SERVICES) +
                               " -ErrorAction SilentlyContinue | Select-Object Name,DisplayName,Status,StartType | ConvertTo-Json")
            try:
                data = json.loads(res["stdout"] or "[]")
            except ValueError:
                data = []
            if isinstance(data, dict):
                data = [data]
            status_map = {1: "stopped", 4: "running", 2: "starting", 3: "stopping"}
            return [{"name": d["Name"], "description": d.get("DisplayName"),
                     "state": status_map.get(d.get("Status"), str(d.get("Status"))).lower()} for d in data]
        script = ("for s in " + " ".join(SAMBA_SERVICES) + "; do "
                  "if systemctl list-unit-files \"$s.service\" >/dev/null 2>&1 && systemctl cat \"$s.service\" >/dev/null 2>&1; then "
                  "echo \"$s|$(systemctl is-active $s)|$(systemctl is-enabled $s 2>/dev/null)\"; fi; done; "
                  "if [ -x /usr/sbin/adac-samba ]; then echo \"samba-ad-dc|$(pgrep -x samba >/dev/null && echo active || echo inactive)|enabled\"; "
                  "else pgrep -x samba >/dev/null && echo 'samba-process|running|' || true; fi")
        res = r.run(script)
        out = []
        for line in res["stdout"].splitlines():
            parts = line.split("|")
            if len(parts) >= 2:
                out.append({"name": parts[0], "state": parts[1], "enabled": parts[2] if len(parts) > 2 else ""})
        return out


class ServiceIn(BaseModel):
    name: str
    action: str  # start | stop | restart


@router.post("/{dc_id}/services")
def service_action(dc_id: int, body: ServiceIn, request: Request):
    s = get_session(request)
    permissions.require(s, "dcs.manage")
    dc = _dc(dc_id)
    if body.action not in ("start", "stop", "restart"):
        raise HTTPException(400, "Invalid action")
    allowed = WIN_SERVICES if dc["type"] == "windows" else SAMBA_SERVICES
    if body.name not in allowed:
        raise HTTPException(400, "Service not managed here")
    with _remote(dc) as r:
        if r.windows:
            verb = {"start": "Start-Service", "stop": "Stop-Service", "restart": "Restart-Service"}[body.action]
            res = r.powershell(f"{verb} -Name '{body.name}' -Force")
        else:
            res = r.root("service", body.name, body.action, timeout=180)
    ok = res["code"] == 0
    audit(s, "dc.service", f"{dc['name']}:{body.name}", ok, {"action": body.action, "output": res["stderr"][-500:]})
    if not ok:
        raise HTTPException(400, res["stderr"] or res["stdout"])
    return {"ok": True}


# ------------------------------------------------------------------ console
class ExecIn(BaseModel):
    command: str
    shell: str = "auto"  # auto | powershell | sh


@router.post("/{dc_id}/exec")
def exec_cmd(dc_id: int, body: ExecIn, request: Request):
    s = get_session(request)
    permissions.require(s, "dcs.manage")
    dc = _dc(dc_id)
    with _remote(dc) as r:
        if r.windows:
            res = r.powershell(body.command + " | Out-String -Width 220", timeout=300)
        else:
            res = r.run(body.command, timeout=300)
    audit(s, "dc.console", dc["name"], res["code"] == 0, {"command": body.command, "exit": res["code"]})
    return res


@router.post("/{dc_id}/samba-tool")
def samba_tool(dc_id: int, body: ExecIn, ad: AD = Depends(ad_dep)):
    """Run samba-tool as the signed-in user (credentials passed on stdin)."""
    permissions.require(ad.session, "dcs.manage")
    dc = _dc(dc_id)
    if dc["type"] != "samba":
        raise HTTPException(400, "samba-tool is only available on Samba DCs")
    user, pw = _creds(ad)
    args = body.command.strip()
    if args.startswith("samba-tool"):
        args = args[len("samba-tool"):].strip()
    with _remote(dc) as r:
        cmd, stdin = samba_tool_cmd(args, user, pw)
        res = r.run(cmd, stdin, timeout=300)
    audit(ad, "dc.samba_tool", dc["name"], res["code"] == 0, {"args": args, "exit": res["code"]})
    return res


# ------------------------------------------------------------------ DNS writes
class DnsIn(BaseModel):
    zone: str
    name: str
    type: str
    data: str
    ttl: int | None = None


def _dns_ps(op: str, b: DnsIn):
    z, n = b.zone.replace("'", "''"), b.name.replace("'", "''")
    d = b.data.replace("'", "''")
    t = b.type.upper()
    if op == "add":
        if t == "A":
            return f"Add-DnsServerResourceRecordA -ZoneName '{z}' -Name '{n}' -IPv4Address '{d}'"
        if t == "AAAA":
            return f"Add-DnsServerResourceRecordAAAA -ZoneName '{z}' -Name '{n}' -IPv6Address '{d}'"
        if t == "CNAME":
            return f"Add-DnsServerResourceRecordCName -ZoneName '{z}' -Name '{n}' -HostNameAlias '{d}'"
        if t == "PTR":
            return f"Add-DnsServerResourceRecordPtr -ZoneName '{z}' -Name '{n}' -PtrDomainName '{d}'"
        if t == "MX":
            pref, host = d.split(None, 1)
            return f"Add-DnsServerResourceRecordMX -ZoneName '{z}' -Name '{n}' -MailExchange '{host}' -Preference {int(pref)}"
        if t == "TXT":
            return f"Add-DnsServerResourceRecord -Txt -ZoneName '{z}' -Name '{n}' -DescriptiveText '{d}'"
        if t == "SRV":
            prio, weight, port, host = d.split()
            return (f"Add-DnsServerResourceRecord -Srv -ZoneName '{z}' -Name '{n}' -DomainName '{host}' "
                    f"-Priority {int(prio)} -Weight {int(weight)} -Port {int(port)}")
        if t == "NS":
            return f"Add-DnsServerResourceRecord -NS -ZoneName '{z}' -Name '{n}' -NameServer '{d}'"
        raise HTTPException(400, f"Unsupported record type {t}")
    return (f"Get-DnsServerResourceRecord -ZoneName '{z}' -Name '{n}' -RRType {t} | "
            f"Where-Object {{ ($_.RecordData | Out-String) -match [regex]::Escape('{d.rstrip('.')}') }} | "
            f"Remove-DnsServerResourceRecord -ZoneName '{z}' -Force")


def _dns_samba(op: str, b: DnsIn):
    data = b.data
    if b.type.upper() == "MX":
        pref, host = data.split(None, 1)
        data = f"{host} {pref}"  # samba-tool expects "host preference"
    if b.type.upper() == "SRV":
        prio, weight, port, host = data.split()
        data = f"{host} {port} {prio} {weight}"  # samba-tool: "target port priority weight"
    return (f"dns {op} $(hostname -f) {shlex.quote(b.zone)} {shlex.quote(b.name)} "
            f"{shlex.quote(b.type.upper())} {shlex.quote(data)}")


def _dns_run(ad: AD, op: str, body: DnsIn):
    user, pw = _creds(ad)
    with _remote(ad.dc) as r:
        if r.windows:
            res = r.powershell(_dns_ps(op, body))
        else:
            cmd, stdin = samba_tool_cmd(_dns_samba(op, body), user, pw)
            res = r.run(cmd, stdin)
    ok = res["code"] == 0
    audit(ad, f"dns.{op}", f"{body.name}.{body.zone}", ok, {**body.dict(), "output": (res["stdout"] + res["stderr"])[-500:]})
    if not ok:
        raise HTTPException(400, (res["stderr"] or res["stdout"]).strip() or "DNS operation failed")
    return {"ok": True, "output": res["stdout"]}


@router.post("/dns/record")
def dns_add(body: DnsIn, ad: AD = Depends(ad_dep)):
    return _dns_run(ad, "add", body)


@router.post("/dns/record/delete")
def dns_delete(body: DnsIn, ad: AD = Depends(ad_dep)):
    return _dns_run(ad, "delete", body)


class ZoneIn(BaseModel):
    zone: str


@router.post("/dns/zone")
def zone_create(body: ZoneIn, ad: AD = Depends(ad_dep)):
    user, pw = _creds(ad)
    with _remote(ad.dc) as r:
        if r.windows:
            res = r.powershell(f"Add-DnsServerPrimaryZone -Name '{body.zone}' -ReplicationScope Domain")
        else:
            cmd, stdin = samba_tool_cmd(f"dns zonecreate $(hostname -f) {shlex.quote(body.zone)}", user, pw)
            res = r.run(cmd, stdin)
    ok = res["code"] == 0
    audit(ad, "dns.zone_create", body.zone, ok)
    if not ok:
        raise HTTPException(400, res["stderr"] or res["stdout"])
    return {"ok": True}


@router.post("/dns/zone/delete")
def zone_delete(body: ZoneIn, ad: AD = Depends(ad_dep)):
    user, pw = _creds(ad)
    with _remote(ad.dc) as r:
        if r.windows:
            res = r.powershell(f"Remove-DnsServerZone -Name '{body.zone}' -Force")
        else:
            cmd, stdin = samba_tool_cmd(f"dns zonedelete $(hostname -f) {shlex.quote(body.zone)}", user, pw)
            res = r.run(cmd, stdin)
    ok = res["code"] == 0
    audit(ad, "dns.zone_delete", body.zone, ok)
    if not ok:
        raise HTTPException(400, res["stderr"] or res["stdout"])
    return {"ok": True}
