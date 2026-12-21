"""Add a domain controller: turn a Linux server into an additional Samba DC of this domain.

The console only does the one-time setup over SSH (packages, `samba-tool domain join ... DC`,
Kerberos/DNS, starting Samba, the initial SYSVOL copy and, optionally, DC-side SYSVOL replication).
From then on the new DC replicates with the others by itself (DRS for the directory, the pull job for
SYSVOL); the Replication pages show whether that is actually working.

Two calls: /preflight checks everything without changing anything and returns the server's SSH host
key for the admin to confirm; /start re-checks and runs the setup as a background job whose
progress is polled from /jobs/{id}.
"""
import datetime as dt
import ipaddress
import re
import secrets
import shlex
import socket
import threading
import time

import paramiko
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import adutil, crypto, db, dcstore
from ..ldapconn import AD
from ..remote import Remote, RemoteError, fingerprint, samba_tool_cmd
from ..sessions import ad_dep, audit, open_ad, service_account


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False

router = APIRouter(prefix="/api/replication/new-dc", tags=["new-dc"])

AD_PORTS = [(53, "DNS"), (88, "Kerberos"), (135, "RPC endpoint mapper"), (389, "LDAP"), (445, "SMB")]
DC_PORTS = {53, 88, 135, 139, 389, 445, 464, 636, 3268, 3269}
DEBIAN_PKGS = "samba samba-ad-dc samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind krb5-user ldb-tools smbclient rsync bind9-dnsutils"
DEBIAN_PKGS_OLD = "samba winbind krb5-user ldb-tools smbclient rsync dnsutils"


class NewDcIn(BaseModel):
    host: str                        # how the console reaches the server over SSH (name or IP)
    port: int = 22
    username: str = "root"
    auth: str = "password"           # password | key
    password: str = ""
    private_key: str = ""
    passphrase: str = ""
    sudo: bool = False
    via: str = ""                    # existing DC to join through (default: the DC you're signed in to)
    site: str = ""                   # AD site for the new DC (default: the join DC's site)
    dns_forwarder: str = ""          # where the new DC's DNS sends non-AD names (default: the server's current DNS)
    install_packages: bool = True
    sysvol_replication: bool = True  # set up DC-side SYSVOL replication from the PDC emulator
    host_key: str = ""               # the key shown by /preflight, confirmed by the admin (required for /start)
    prepared: str = ""               # a container from "In a Docker container" (dockerdc.py) instead of the SSH fields


# ------------------------------------------------------------------ SSH to a server not yet in the console
def _fetch_host_key(host: str, port: int) -> str:
    try:
        sock = socket.create_connection((host, port), 10)
    except OSError as e:
        raise HTTPException(503, f"Can't reach {host}:{port} over the network: {e}")
    t = paramiko.Transport(sock)
    try:
        t.start_client(timeout=15)
        k = t.get_remote_server_key()
        return k.get_name() + " " + k.get_base64()
    except paramiko.SSHException as e:
        raise HTTPException(503, f"{host}:{port} didn't complete an SSH handshake: {e}")
    finally:
        t.close()


def _target_rec(b: NewDcIn, host_key: str) -> dict:
    enc = lambda v: crypto.encrypt(v) if v else ""  # noqa: E731 - Remote reads secrets encrypted, as stored
    return {"id": None, "name": b.host, "host": b.host, "type": "samba",
            "ssh": {"enabled": True, "host": b.host, "port": b.port, "username": b.username, "auth": b.auth,
                    "password": enc(b.password), "private_key": enc(b.private_key), "passphrase": enc(b.passphrase),
                    "sudo": b.sudo, "host_key": host_key}}


def _join_creds(ad: AD):
    s = ad.session
    if s.kind == "ad":
        return (s.upn or s.username), s.password(), s.dn
    sa = service_account()
    if not sa:
        raise HTTPException(409, "No service account configured: sign in with an AD admin account to add a DC")
    return sa["username"], sa["password"], None


def _user_dn(ad: AD, user: str, dn: str | None):
    if dn:
        return dn
    u = user.split("\\")[-1]
    f = f"(userPrincipalName={adutil.escape_filter(u)})" if "@" in u else f"(sAMAccountName={adutil.escape_filter(u)})"
    hits = ad.search(ad.base, f"(&(objectClass=user){f})", attrs=["1.1"])
    if not hits and "@" in u:
        hits = ad.search(ad.base, f"(&(objectClass=user)(sAMAccountName={adutil.escape_filter(u.split('@')[0])}))", attrs=["1.1"])
    return hits[0]["dn"] if hits else None


def _is_domain_admin(ad: AD, user_dn: str) -> bool:
    sid = ad.info.get("domain_sid") or ""
    for rid in (512, 519):
        hits = ad.search(ad.base, f"(&(objectSid={sid}-{rid})(member:1.2.840.113556.1.4.1941:={adutil.escape_filter(user_dn)}))",
                         attrs=["1.1"])
        if hits:
            return True
    return False


def _sites(ad: AD) -> list[str]:
    return sorted(adutil.first(e, "cn") for e in ad.search("CN=Sites," + ad.info["config_nc"], "(objectClass=site)",
                                                           attrs=["cn"], scope="one"))


def _dc_site(ad: AD, host: str) -> str:
    for e in ad.search("CN=Sites," + ad.info["config_nc"], f"(&(objectClass=server)(dNSHostName={adutil.escape_filter(host)}))",
                       attrs=["1.1"]):
        parts = adutil.split_dn(e["dn"])  # CN=DC1,CN=Servers,CN=<site>,CN=Sites,...
        if len(parts) > 2:
            return parts[2].split("=", 1)[1]
    return ""


def _dc_time(ad: AD) -> float | None:
    try:
        v = adutil.first(ad.rootdse(["currentTime"]), "currentTime")
        v = str(v)
        if re.match(r"^\d{14}", v):
            return dt.datetime.strptime(v[:14], "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc).timestamp()
        return dt.datetime.fromisoformat(v).timestamp()
    except Exception:  # noqa: BLE001
        return None


FACTS = r"""
echo "uid=$(id -u)"
. /etc/os-release 2>/dev/null; echo "os=$PRETTY_NAME"; echo "os_id=$ID"; echo "os_like=$ID_LIKE"
echo "hostname=$(hostname -s 2>/dev/null || hostname)"
echo "fqdn=$(hostname -f 2>/dev/null)"
echo "samba_tool=$(command -v samba-tool)"
echo "samba_bin=$(command -v samba)"
echo "nsupdate=$(command -v nsupdate)"
echo "samba_version=$(samba -V 2>/dev/null)"
echo "apt=$(command -v apt-get)"
echo "systemd=$([ -d /run/systemd/system ] && echo 1)"
echo "provisioned=$([ -f /var/lib/samba/private/sam.ldb ] && echo 1)"
echo "epoch=$(date -u +%s)"
echo "nameserver=$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf 2>/dev/null)"
echo "ips=$(hostname -I 2>/dev/null)"
echo "bash=$(command -v bash)"
if [ -f /etc/adac-container ]; then . /etc/adac-container; echo "container_ip=$ip"; fi
echo "listen=$( (ss -H -lntup 2>/dev/null || netstat -lntup 2>/dev/null | tail -n +3) | awk '{for(i=1;i<=NF;i++) if ($i ~ /:[0-9]+$/) {print $i"|"$NF; break}}' | tr '\n' ' ')"
"""


def _facts(r: Remote) -> dict:
    res = r.run(FACTS, timeout=60)
    out = {}
    for line in (res["stdout"] or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _listeners(listen: str) -> list[dict]:
    rows = []
    for item in listen.split():
        addr, _, proc = item.partition("|")
        m = re.search(r":(\d+)$", addr)
        if not m:
            continue
        pm = re.search(r'\(\("([^"]+)"', proc)
        rows.append({"addr": addr, "port": int(m.group(1)), "proc": pm.group(1) if pm else ""})
    return rows


def container_listeners(rows: list, ip: str) -> list:
    """In our container (on the host's network) Samba listens on one address only, so what's on the others doesn't matter."""
    if not ip:
        return rows
    return [x for x in rows if x["addr"].rsplit(":", 1)[0].split("%")[0].strip("[]") in ("", "*", "0.0.0.0", "::", "127.0.0.1", ip)]


def bind_options(ip: str) -> str:
    """samba-tool options that keep Samba (and the addresses it registers in DNS) to this one address."""
    return f" --option={shlex.quote('interfaces = 127.0.0.1 ' + ip)} --option={shlex.quote('bind interfaces only = yes')}" if ip else ""


# our container has its own way to start Samba; other servers without systemd just start it
START_SAMBA = "if [ -x /usr/sbin/adac-samba ]; then /usr/sbin/adac-samba start; else pgrep -x samba >/dev/null || samba -D; fi"


# ------------------------------------------------------------------ preflight
def _check(checks, cid, label, state, detail):
    checks.append({"id": cid, "label": label, "state": state, "detail": detail})


def _preflight(ad: AD, b: NewDcIn, host_key: str):
    checks = []
    domain = ad.info["domain"].lower()
    via = (b.via or ad.info.get("dns_host") or ad.dc["host"]).strip()
    facts = {"domain": domain, "via": via, "sites": _sites(ad)}
    facts["site"] = b.site or _dc_site(ad, via) or "Default-First-Site-Name"

    # who joins
    user, pw, dn = _join_creds(ad)
    udn = _user_dn(ad, user, dn)
    if not udn or not _is_domain_admin(ad, udn):
        _check(checks, "creds", "Permission to add a DC", "fail",
               f"{user} isn't a member of Domain Admins or Enterprise Admins, which joining a DC requires.")
    else:
        _check(checks, "creds", "Permission to add a DC", "ok", f"The join runs as {user} (Domain Admins)")

    try:
        r = Remote(_target_rec(b, host_key))
    except RemoteError as e:
        _check(checks, "ssh", "Sign in to the server over SSH", "fail", e.message)
        return checks, facts
    with r:
        f = _facts(r)
        facts.update({k: f.get(k, "") for k in ("os", "hostname", "fqdn", "samba_version", "ips", "nameserver")})
        if f.get("uid") != "0":
            _check(checks, "ssh", "Sign in to the server over SSH", "fail",
                   f"Signed in as {b.username}, but commands don't run as root. Use root, or tick 'Use sudo' "
                   "(the account needs passwordless sudo).")
            return checks, facts
        _check(checks, "ssh", "Sign in to the server over SSH", "ok",
               f"{b.username}@{b.host} · {f.get('os') or 'unknown OS'}" + (" (via sudo)" if b.sudo else ""))

        # name
        name = (f.get("hostname") or "").split(".")[0]
        facts["name"] = name.upper()
        facts["new_fqdn"] = f"{name.lower()}.{domain}"
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$", name) or name.isdigit():
            _check(checks, "name", "Server name", "fail",
                   f"The host name '{name}' can't be a DC name (1-15 letters, digits or hyphens). Rename the server first.")
        else:
            esc = adutil.escape_filter(name)
            taken = ad.search(ad.base, f"(sAMAccountName={esc}$)", attrs=["1.1"])
            srv_all = ad.search("CN=Sites," + ad.info["config_nc"], f"(&(objectClass=server)(cn={esc}))", attrs=["1.1"])
            srv = [x for x in srv_all if ad.search(x["dn"], "(objectClass=nTDSDSA)", attrs=["1.1"])]
            facts["leftover_server_objects"] = len(srv_all) - len(srv)
            if srv:
                _check(checks, "name", "Server name", "fail",
                       f"A DC named {name.upper()} already exists in AD. If it's a dead DC being rebuilt, remove it first "
                       "(Domain > Operations masters > Remove a dead DC).")
            elif taken:
                _check(checks, "name", "Server name", "fail",
                       f"A computer account {name.upper()}$ already exists. Delete it in Computers (if it's this server's old "
                       "account) or rename the server.")
            elif time.time() - ((db.get_setting("removed_dcs") or {}).get(name.lower()) or 0) < 36000:
                _check(checks, "name", "Server name", "warn",
                       f"A DC named {name.upper()} was removed less than 10 hours ago. The other DCs may still hold Kerberos "
                       "tickets for the old one, so they can't pull changes from the new one until those expire. After the "
                       "join, restart Samba on the other DCs (systemctl restart samba-ad-dc) or use a different name.")
            else:
                fq = (f.get("fqdn") or "").lower()
                _check(checks, "name", "Server name", "ok" if fq in ("", facts["new_fqdn"]) else "warn",
                       f"Joins as {name.upper()} ({facts['new_fqdn']})" +
                       ("" if fq in ("", facts["new_fqdn"]) else f". The server calls itself {fq}; that's fine for "
                        "Samba, but setting its domain to " + domain + " avoids confusion."))

        # already a DC?
        if f.get("provisioned"):
            facts["existing_dc"] = True
            _check(checks, "fresh", "Server not already a DC", "fail",
                   "This server already has a Samba AD database (/var/lib/samba/private/sam.ldb). Nothing was changed. If it's a working "
                   "DC, connect to it instead of adding it; to rebuild it, demote it or remove that database first.")
        else:
            _check(checks, "fresh", "Server not already a DC", "ok", "No existing Samba AD database")

        # packages
        is_deb = "debian" in (f.get("os_id", "") + " " + f.get("os_like", "")).lower() and f.get("apt")
        if f.get("samba_tool") and f.get("samba_bin"):
            if f.get("nsupdate"):
                _check(checks, "pkgs", "Samba AD DC software", "ok", f.get("samba_version") or "Installed")
            else:
                _check(checks, "pkgs", "Samba AD DC software", "warn" if is_deb else "fail",
                       (f.get("samba_version") or "Samba") + ", but nsupdate is missing (the DC uses it to register itself in DNS)"
                       + (": will be installed (bind9-dnsutils)" if is_deb else ": install bind-utils / bind9-dnsutils first"))
        elif is_deb and b.install_packages:
            _check(checks, "pkgs", "Samba AD DC software", "warn", "Not installed yet: will be installed with apt (" + DEBIAN_PKGS + ")")
        elif is_deb:
            _check(checks, "pkgs", "Samba AD DC software", "fail", "Not installed. Allow the console to install it, or run: apt-get install " + DEBIAN_PKGS)
        else:
            _check(checks, "pkgs", "Samba AD DC software", "fail",
                   "Samba AD DC isn't installed and this isn't a Debian/Ubuntu server, where the console can install it. "
                   "Install Samba with AD DC support yourself (distribution Samba builds on RHEL can't be DCs).")

        # can the disk hold Samba's ACLs? (Proxmox LXC / ZFS are the usual trouble)
        from .. import fscheck
        fs = fscheck.check(r)
        facts["fs"] = fs
        if fs.get("ok") is None:
            _check(checks, "fs", "File system supports Samba's ACLs", "warn", f"Couldn't test: {fs.get('error')}")
        elif fs["ok"]:
            _check(checks, "fs", "File system supports Samba's ACLs", "ok", fs["summary"] + " (POSIX ACLs and security.* attributes work)")
        else:
            _check(checks, "fs", "File system supports Samba's ACLs", "fail",
                   fs["summary"] + ". " + "; ".join(fs["problems"]) + ". Group Policy files would get the wrong permissions "
                   "(sysvolreset fails). See the fix below.")

        # ports already in use on the server
        clash, notes = {}, set()
        facts["container"] = bool(f.get("container_ip"))
        for l in container_listeners(_listeners(f.get("listen", "")), f.get("container_ip", "")):
            if l["port"] not in DC_PORTS:
                continue
            p = l["proc"]
            if re.match(r"^(ldap|kdc|dns|rpc|cldap|nbt|kpasswd|drepl|samba)[\[(]", p) or p == "samba":
                clash.setdefault("Samba AD DC (already running)", set()).add(l["port"])
            elif p in ("smbd", "nmbd", "winbindd"):
                notes.add(f"{p} (will be stopped: the AD DC service replaces it)")
            elif p == "systemd-resolve" and l["port"] == 53:
                notes.add("systemd-resolved's DNS stub on 53 (will be turned off: Samba serves DNS)")
            else:
                clash.setdefault(p or "an unknown program", set()).add(l["port"])
        if clash:
            _check(checks, "ports", "DC ports free on the server", "fail",
                   "Already in use: " + "; ".join(f"{p} on {', '.join(map(str, sorted(ports)))}" for p, ports in clash.items())
                   + ". Stop those services first.")
        else:
            _check(checks, "ports", "DC ports free on the server", "warn" if notes else "ok",
                   "; ".join(sorted(set(notes))) or "53, 88, 389, 445 and the other DC ports are free")

        # can it reach the join DC?
        ip = ""
        res = r.run(f"getent hosts {shlex.quote(via)} | awk '{{print $1; exit}}'")
        ip = (res["stdout"] or "").strip()
        if not ip:
            try:
                ip = socket.gethostbyname(via)
            except OSError:
                ip = ""
        facts["via_ip"] = ip
        if not ip:
            _check(checks, "reach", f"Reach {via}", "fail", f"Neither the server nor the console can resolve {via}.")
        elif not f.get("bash"):
            _check(checks, "reach", f"Reach {via}", "warn", "Can't test ports (bash isn't installed); the join will show if they're blocked")
        else:
            script = "; ".join(f"timeout 4 bash -c 'exec 3<>/dev/tcp/{ip}/{p}' 2>/dev/null && echo {p}=ok || echo {p}=no"
                               for p, _ in AD_PORTS)
            out = r.run(script, timeout=40)["stdout"]
            blocked = [f"{p} ({n})" for p, n in AD_PORTS if f"{p}=ok" not in out]
            _check(checks, "reach", f"Reach {via} ({ip})", "fail" if blocked else "ok",
                   ("Blocked from the server: " + ", ".join(blocked) + ". DCs also need RPC ports 49152-65535 between them.")
                   if blocked else "DNS, Kerberos, RPC, LDAP and SMB answer")

        # clocks (Kerberos allows 5 minutes)
        dct = _dc_time(ad) or time.time()
        try:
            skew = abs(int(f.get("epoch") or 0) - dct)
        except ValueError:
            skew = 0
        facts["skew"] = int(skew)
        _check(checks, "time", "Clock", "fail" if skew > 240 else "warn" if skew > 30 else "ok",
               f"{int(skew)} s apart from {via}" + (". Kerberos fails beyond 5 minutes: fix NTP/chrony first." if skew > 240
                                                    else ". Set up NTP (chrony) on the server." if skew > 30 else ""))

        # DNS forwarder for the new DC
        fwd = b.dns_forwarder.strip() or f.get("nameserver", "")
        if fwd.startswith("127.0.0.53") or fwd == ip:
            fwd = ""
        facts["dns_forwarder"] = fwd
        _check(checks, "dns", "DNS forwarder", "ok" if fwd else "warn",
               f"Names outside {domain} go to {fwd}" if fwd else
               "None found: the new DC won't resolve internet names until you set 'dns forwarder' in its smb.conf")

    return checks, facts


@router.post("/preflight")
def preflight(b: NewDcIn, ad: AD = Depends(ad_dep)):
    if ad.dc.get("type") == "windows":
        raise HTTPException(400, "Adding Samba DCs to a domain run by Windows DCs isn't supported here; promote with Install-ADDSDomainController.")
    from . import dockerdc
    known = bool(dockerdc.resolve(b).host_key) and bool(b.prepared)
    key = _fetch_host_key(b.host, b.port)
    if b.host_key and b.host_key != key:
        raise HTTPException(409, f"The server's SSH host key changed since you confirmed it (now {fingerprint(key)})")
    checks, facts = _preflight(ad, b, key)
    return {"known_key": known, "ok": not any(c["state"] == "fail" for c in checks), "checks": checks, "facts": facts,
            "host_key": key, "fingerprint": fingerprint(key)}


# ------------------------------------------------------------------ the job
JOBS: dict[str, dict] = {}
_jlock = threading.Lock()

STEPS = [
    ("install", "Install Samba"),
    ("prepare", "Prepare the server"),
    ("join", "Join the domain as a domain controller"),
    ("start", "Configure Kerberos and DNS, start Samba"),
    ("register", "Add it to the console"),
    ("wait", "Wait for the directory to replicate"),
    ("sysvol", "Copy SYSVOL (Group Policy files and scripts)"),
    ("verify", "Check replication"),
]


def _new_job(owner: str, title: str, steps=None, kind: str = "add") -> dict:
    jid = secrets.token_urlsafe(9)
    job = {"id": jid, "owner": owner, "title": title, "kind": kind, "state": "running", "created": time.time(), "finished": None,
           "steps": [], "log": [], "result": None, "error": None}
    for i, l in (steps or STEPS):
        st = StepDict(id=i, label=l, state="pending", detail="", log="")
        st.job = job
        job["steps"].append(st)
    with _jlock:
        for k in [k for k, v in JOBS.items() if time.time() - v["created"] > 86400]:
            JOBS.pop(k, None)
        JOBS[jid] = job
    job_say(job, f"{title}: started")
    return job


LOG_MAX = 6000  # entries per job (each a line of ours or a chunk of command output)


def job_say(job, text, kind="say", step=None):
    """Append to a job's live log. kind: say (our own line, timestamped) | out (raw command output) | cmd."""
    log = job.setdefault("log", [])
    log.append({"t": time.time(), "k": kind, "s": step, "x": text})
    if len(log) > LOG_MAX:
        del log[:len(log) - LOG_MAX]
        job["log_dropped"] = job.get("log_dropped", 0) + 1


class StepDict(dict):
    """A job step (a dict, so it serialises as JSON) that can also write to the job's live log."""
    job = None

    def say(self, text):
        job_say(self.job, text, "say", self["id"])

    def out(self, chunk):
        self["log"] = ((self.get("log") or "") + chunk)[-20000:]
        job_say(self.job, chunk, "out", self["id"])

    def run(self, r, cmd, stdin=None, timeout=120, show=None):
        """Run over SSH with the output streamed into the step's and the job's live log."""
        shown = show or cmd.replace("IFS= read -r PASSWD; export PASSWD; ", "")
        job_say(self.job, shown, "cmd", self["id"])
        res = r.run(cmd, stdin, timeout, on_output=self.out)
        job_say(self.job, f"exit code {res['code']} · {res['ms'] / 1000:.1f}s", "say", self["id"])
        res["_streamed"] = True
        return res


class _Step:
    def __init__(self, job, sid):
        self.s = next(x for x in job["steps"] if x["id"] == sid)

    def __enter__(self):
        self.s["state"] = "running"
        self.s["started"] = time.time()
        self.s.say(f"▶ {self.s['label']}")
        return self.s

    def __exit__(self, et, e, tb):
        self.s["seconds"] = int(time.time() - self.s["started"])
        if et is None:
            if self.s["state"] == "running":
                self.s["state"] = "ok"
        else:
            self.s["state"] = "fail"
            self.s["detail"] = getattr(e, "message", None) or getattr(e, "detail", None) or str(e)
        mark = {"ok": "✔", "warn": "⚠", "fail": "✖"}.get(self.s["state"], "•")
        self.s.say(f"{mark} {self.s['label']} ({self.s['seconds']}s){': ' + self.s['detail'] if self.s['detail'] else ''}")
        return False


def _skip(job, sid, why):
    s = next(x for x in job["steps"] if x["id"] == sid)
    s.update(state="skipped", detail=why)
    s.say(f"– {s['label']}: skipped. {why}")


def _log(step, res):
    """Add a (non-streamed) command result to the step's log."""
    if res.get("_streamed"):
        return
    text = (res.get("stdout") or "") + (res.get("stderr") or "")
    if hasattr(step, "out"):
        if text:
            step.out(text if text.endswith("\n") else text + "\n")
    else:
        step["log"] = ((step.get("log") or "") + text)[-20000:]


def _run_job(job: dict, session, b: NewDcIn, facts: dict, via_rec: dict):
    ad = None
    try:
        ad = open_ad(session)
        ad.session = session
        user, pw, _ = _join_creds(ad)
        rec = _target_rec(b, b.host_key)
        domain, name, via, via_ip = facts["domain"], facts["name"], facts["via"], facts["via_ip"]
        fqdn = facts["new_fqdn"]
        with Remote(rec) as r:
            f = _facts(r)
            # 1. packages
            if f.get("samba_tool") and f.get("samba_bin") and f.get("nsupdate"):
                _skip(job, "install", "Already installed: " + (f.get("samba_version") or "Samba"))
            elif f.get("samba_tool") and f.get("samba_bin"):
                with _Step(job, "install") as s:
                    # samba_dnsupdate needs nsupdate to keep the DC's own DNS records (SRV, _msdcs) current
                    if not f.get("apt"):
                        s["state"] = "warn"
                        s["detail"] = "Samba is installed, but nsupdate isn't: install bind9-dnsutils/bind-utils so the DC keeps its DNS records current"
                    else:
                        res = s.run(r, "export DEBIAN_FRONTEND=noninteractive; apt-get install -y bind9-dnsutils || "
                                    "(apt-get update && apt-get install -y bind9-dnsutils) || apt-get install -y dnsutils", timeout=900)
                        s["state"] = "ok" if res["code"] == 0 else "warn"
                        s["detail"] = ("Samba was installed; added nsupdate (bind9-dnsutils), which the DC needs to register itself in DNS"
                                       if res["code"] == 0 else "Couldn't install bind9-dnsutils (nsupdate); the DC can't update its own DNS records")
            else:
                with _Step(job, "install") as s:
                    s["detail"] = "apt-get install " + DEBIAN_PKGS
                    res = s.run(r, "export DEBIAN_FRONTEND=noninteractive; apt-get update && "
                                f"(apt-get install -y {DEBIAN_PKGS} || apt-get install -y {DEBIAN_PKGS_OLD})", timeout=1800)
                    if res["code"] != 0:
                        raise RemoteError("Package installation failed: " + (res["stderr"] or res["stdout"]).strip()[-600:])
                    s["detail"] = "Installed: " + s.run(r, "samba -V")["stdout"].strip()
            # 2. prepare
            with _Step(job, "prepare") as s:
                ts = dt.datetime.now().strftime("%Y%m%d%H%M%S")
                cmds = [
                    # file-server services the package starts; the AD DC service replaces them
                    "if [ -d /run/systemd/system ]; then for u in smbd nmbd winbind; do systemctl disable --now $u >/dev/null 2>&1; done; "
                    "systemctl mask smbd nmbd winbind >/dev/null 2>&1; else pkill -x smbd; pkill -x nmbd; pkill -x winbindd; fi; true",
                    # systemd-resolved's stub would block Samba's DNS on port 53
                    "if [ -d /run/systemd/system ] && systemctl is-active --quiet systemd-resolved; then mkdir -p /etc/systemd/resolved.conf.d && "
                    "printf '[Resolve]\\nDNSStubListener=no\\n' > /etc/systemd/resolved.conf.d/adac-samba-dc.conf && systemctl restart systemd-resolved; fi; true",
                    f"[ -f /etc/samba/smb.conf ] && mv /etc/samba/smb.conf /etc/samba/smb.conf.adac-{ts}; true",
                    f"[ -f /etc/krb5.conf ] && cp -p /etc/krb5.conf /etc/krb5.conf.adac-{ts}; true",
                    f"cp -pL /etc/resolv.conf /etc/resolv.conf.adac-{ts} 2>/dev/null; rm -f /etc/resolv.conf; "
                    f"printf 'search {domain}\\nnameserver {via_ip}\\n' > /etc/resolv.conf",
                ]
                for c in cmds:
                    res = s.run(r, c)
                    if res["code"] != 0:
                        raise RemoteError(f"Preparing the server failed: {(res['stderr'] or res['stdout']).strip()[-400:]}")
                # through the domain's own DNS now: does the join DC's name lead to where it answers?
                got = (r.run(f"getent hosts {shlex.quote(via)} | awk '{{print $1; exit}}'")["stdout"] or "").strip()
                s.say(f"The domain's DNS resolves {via} to {got or 'nothing'} (it answers at {via_ip})")
                if got and not _is_ip(got):
                    got = ""
                if got != via_ip:
                    ok389 = got and r.run(f"timeout 4 bash -c 'exec 3<>/dev/tcp/{got}/389' 2>/dev/null")["code"] == 0
                    if not ok389:
                        r.run(f"[ -f /etc/resolv.conf.adac-{ts} ] && cat /etc/resolv.conf.adac-{ts} > /etc/resolv.conf; "
                              f"[ -f /etc/samba/smb.conf.adac-{ts} ] && mv /etc/samba/smb.conf.adac-{ts} /etc/samba/smb.conf; true")
                        raise RemoteError(
                            f"The domain's DNS says {via} is at {got or '(no record)'}, but it answers at {via_ip}: its DNS record is "
                            f"stale or missing, so the join can't reach it. Fix the A record (DNS page, or 'samba-tool dns update' on "
                            f"{via}) and retry. The server's DNS settings were restored from /etc/resolv.conf.adac-{ts}.")
                s["detail"] = f"Stopped file-server services, backed up configs (*.adac-{ts}), DNS points to {via} for the join"
            # 3. join
            with _Step(job, "join") as s:
                if facts.get("leftover_server_objects"):  # empty Sites entry from an earlier demote of the same name
                    from .dcremove import remove_empty_server_objects
                    remove_empty_server_objects(ad, name)
                args = (f"domain join {shlex.quote(domain)} DC --server={shlex.quote(via)} --dns-backend=SAMBA_INTERNAL "
                        f"--site={shlex.quote(facts['site'])}"
                        + (f" --option={shlex.quote('dns forwarder = ' + facts['dns_forwarder'])}" if facts.get("dns_forwarder") else "")
                        + bind_options(f.get("container_ip", "")))
                cmd, stdin = samba_tool_cmd(args, user, pw)
                s["detail"] = f"samba-tool {args} -U {user}"
                res = s.run(r, cmd, stdin, timeout=3600)
                if res["code"] != 0:
                    tail = (res["stderr"] or res["stdout"]).strip().splitlines()
                    raise RemoteError("samba-tool domain join failed: " + " ".join(tail[-4:])[-800:])
                s["detail"] = f"Joined {domain} as {name} in site {facts['site']}"
            # 4. kerberos, dns, start
            with _Step(job, "start") as s:
                s.run(r, "cp /var/lib/samba/private/krb5.conf /etc/krb5.conf && echo 'krb5.conf: realm settings from the domain'")
                if not _is_ip(via_ip) or not re.fullmatch(r"[A-Za-z0-9.-]+", domain):
                    raise RemoteError(f"Unexpected domain name or address ({domain}, {via_ip})")
                s.run(r, f"printf 'search {domain}\\nnameserver 127.0.0.1\\nnameserver {via_ip}\\n' > /etc/resolv.conf && cat /etc/resolv.conf")
                if f.get("systemd"):
                    res = s.run(r, "systemctl unmask samba-ad-dc >/dev/null 2>&1; systemctl enable samba-ad-dc && systemctl restart samba-ad-dc",
                                timeout=180)
                else:
                    res = s.run(r, START_SAMBA, timeout=120)
                if res["code"] != 0:
                    raise RemoteError("Samba didn't start: " + (res["stderr"] or res["stdout"]).strip()[-600:])
                up = False
                ports = {}
                for i in range(45):
                    chk = r.run("for p in 53 88 389 445 636; do (timeout 2 bash -c \"exec 3<>/dev/tcp/127.0.0.1/$p\" 2>/dev/null "
                                "|| ss -lnt 2>/dev/null | grep -q \":$p \") && echo $p=up || echo $p=down; done")["stdout"]
                    ports = dict(x.split("=") for x in chk.split() if "=" in x)
                    if i % 3 == 0 or ports.get("389") == "up":
                        s.say("Samba ports: " + "  ".join(f"{p} {'✔' if v == 'up' else '…'}" for p, v in ports.items()))
                    if ports.get("389") == "up":
                        up = True
                        break
                    time.sleep(2)
                if not up:
                    s.run(r, "journalctl -u samba-ad-dc --no-pager -n 40 2>/dev/null || tail -n 40 /var/log/samba/log.samba")
                    raise RemoteError("Samba was started but isn't answering LDAP after 90 s. Its log is in the job log.")
                # show the service actually running
                s.run(r, "systemctl status samba-ad-dc --no-pager -n 5 2>/dev/null | head -n 12" if f.get("systemd")
                      else "ps -o pid,etime,args -C samba | head -n 8")
                down = [p for p, v in ports.items() if v != "up"]
                if down:
                    s.say(f"Not answering yet on port(s) {', '.join(down)} (some services start a little later)")
                s["detail"] = ("samba-ad-dc service enabled and running" if f.get("systemd") else "Samba runs, and starts with the container" if f.get("container_ip")
                               else "Samba running (no systemd here: make sure it starts at boot)")
                if not f.get("systemd") and not f.get("container_ip"):
                    s["state"] = "warn"

        # 5. console
        with _Step(job, "register") as s:
            try:
                socket.gethostbyname(fqdn)
                resolves = True
            except OSError:
                resolves = False
            data = {k: via_rec.get(k) for k in ("port", "use_ssl", "start_tls", "verify_tls", "ca_cert", "domain")}
            # carry over a label such as "AUTH (contoso)" so the new DC is listed like its siblings
            m = re.search(r"\s(\([^()]+\))\s*$", via_rec.get("name") or "")
            label = f"{name} {m.group(1)}" if m else name
            data.update({"name": label, "host": fqdn, "type": "samba", "enabled": True, "default": False,
                         "ssh": {"enabled": True, "host": b.host, "port": b.port, "username": b.username, "auth": b.auth,
                                 "password": b.password, "private_key": b.private_key, "passphrase": b.passphrase,
                                 "sudo": b.sudo, "host_key": b.host_key}})
            from . import dockerdc
            data.update(dockerdc.about(b.prepared))
            existing = dcstore.match_host(fqdn)
            if existing:
                data["id"], data["name"] = existing["id"], existing["name"]
            dc_id = dcstore.save_dc(data)
            s["detail"] = f"Added as {data['name']} ({fqdn}) with SSH"
            if not resolves:
                s["state"] = "warn"
                s["detail"] += (f". The console can't resolve {fqdn} yet: point the console's DNS at your DCs, "
                                "or the new DC's page will show it as unreachable.")
            dockerdc.forget(b.prepared)
        new_rec = dcstore.get_dc(dc_id)

        # 6. wait until the DC the console uses knows the new DC (directory replication)
        from .replication import topology
        with _Step(job, "wait") as s:
            seen = False
            for i in range(40):
                try:
                    if any((d.get("host") or "").lower() == fqdn.lower() for d in topology(ad)["dcs"]):
                        seen = True
                        break
                except Exception:  # noqa: BLE001
                    pass
                if i % 5 == 0:
                    s.say(f"{ad.dc['host']} doesn't list {name} yet; checking again…")
                time.sleep(3)
            if not seen:
                s["state"] = "warn"
                s["detail"] = f"{ad.dc['host']} doesn't list {name} yet; it will once replication catches up"
            else:
                s["detail"] = f"{ad.dc['host']} lists {name} as a domain controller"

        # 7. SYSVOL: preferably the new DC's own replication job does the first copy (rsync of everything,
        # then one sysvolreset); otherwise / as a fallback the console mirrors every GPO and the scripts.
        from .sysvolsync import SyncIn, _pdc_host, sync
        with _Step(job, "sysvol") as s:
            pdc = _pdc_host(ad) or via
            if not seen:
                raise RemoteError("Skipped: the console's DC doesn't know the new DC yet. Use Group Policy > SYSVOL consistency later.")
            repl_note = ""
            if b.sysvol_replication:
                from .sysvolrepl import enable_on
                try:
                    r2 = enable_on(ad, fqdn, step=s)
                    if r2.get("ok") and r2.get("state") == "ok":
                        s["detail"] = (f"Pulled from {pdc} by the new DC's own SYSVOL replication job, which now runs every "
                                       f"{r2.get('interval')} min ({r2.get('scheduler')})")
                        repl_note = "done"
                    else:
                        repl_note = f"SYSVOL replication was set up but its first run failed: {r2.get('detail')}"
                except HTTPException as e:
                    repl_note = f"SYSVOL replication couldn't be set up: {e.detail}"
            if repl_note != "done":
                items = ad.search("CN=Policies,CN=System," + ad.base, "(objectClass=groupPolicyContainer)", attrs=["name"], scope="one")
                guids = [(adutil.first(e, "name") or adutil.rdn_value(e["dn"])) for e in items]
                done, errors = 0, []
                for item in guids + ["scripts"]:
                    try:
                        res = sync(SyncIn(item=item, source=pdc, targets=[fqdn], delete_extra=True), ad)
                        for x in res["results"]:
                            if x["ok"]:
                                done += 1
                            else:
                                errors.append(f"{item}: {x['error']}")
                    except HTTPException as e:
                        if item == "scripts" and e.status_code == 404:
                            continue
                        errors.append(f"{item}: {e.detail}")
                s["detail"] = (f"The console copied {done} item(s) from {pdc}"
                               + (f"; {len(errors)} failed: " + "; ".join(errors[:3]) if errors else "")
                               + (f". {repl_note}. Retry in Replication > SYSVOL replication." if repl_note else
                                  ". SYSVOL replication wasn't requested: set it up in Replication > SYSVOL replication, "
                                  "or this DC's GPO files will go stale."))
                s["state"] = "warn"

        # 8. replication check on the new DC
        with _Step(job, "verify") as s:
            with Remote(new_rec) as r:
                # outbound too: let the join DC build its links to the new DC (KCC), then ask it to pull from it now
                for h in (via, fqdn):
                    kcmd, kstdin = samba_tool_cmd(f"drs kcc {shlex.quote(h)}", user, pw)
                    s.run(r, kcmd, kstdin, timeout=180)
                s.say(f"Inbound: {name} pulls from the other DCs. Outbound: asking {via} to pull from {name} now…")
                rcmd, rstdin = samba_tool_cmd(f"drs replicate {shlex.quote(via)} {shlex.quote(fqdn)} {shlex.quote(ad.base)}", user, pw)
                out_res = s.run(r, rcmd, rstdin, timeout=300)
                cmd, stdin = samba_tool_cmd("drs showrepl --summary", user, pw)
                res = s.run(r, cmd, stdin, timeout=180)
            text = (res["stdout"] or "") + (res["stderr"] or "")
            vname = via.split(".")[0].upper()
            if out_res["code"] != 0:
                s["state"] = "warn"
                s["detail"] = (f"{name} receives changes, but {vname} can't pull changes from it yet. If a DC named {name} was "
                               f"removed in the last 10 hours, restart Samba on the other DCs (their Kerberos tickets for the old "
                               "one are still cached); otherwise check RPC ports 135 and 49152-65535 and DNS between the DCs. "
                               "Replication > Status shows when it starts working.")
            elif res["code"] == 0 and "allgood" in text.lower().replace(" ", "").replace("[", "").replace("]", ""):
                s["detail"] = (f"Replication works both ways ({name} ⇄ {vname}); samba-tool drs showrepl: all good. "
                               "Replication runs on the DCs from now on.")
            elif res["code"] == 0:
                s["state"] = "warn"
                s["detail"] = ("Joined, but not every replication link has succeeded yet (normal for the first minutes while "
                               "the KCC builds connections). Watch Replication > Status.")
            else:
                s["state"] = "warn"
                s["detail"] = "Couldn't run samba-tool drs showrepl: " + text.strip()[-300:]
        job["result"] = {"dc_id": dc_id, "name": name, "host": fqdn}
        job["state"] = "done"
        job_say(job, f"Finished: {name} is a domain controller of {domain}")
        audit(ad, "replication.add_dc", fqdn, True, {"via": via, "site": facts["site"],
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
                audit(ad, "replication.add_dc", b.host, False, {"error": job["error"]})
        except Exception:  # noqa: BLE001
            pass
    finally:
        job["finished"] = time.time()
        if ad:
            try:
                ad.close()
            except Exception:  # noqa: BLE001
                pass


@router.post("/start")
def start(b: NewDcIn, ad: AD = Depends(ad_dep)):
    from . import dockerdc
    dockerdc.resolve(b)
    if not b.host_key:
        raise HTTPException(400, "Run the checks first and confirm the server's SSH host key")
    with _jlock:
        if any(j["state"] == "running" for j in JOBS.values()):
            raise HTTPException(409, "A domain controller is already being added; wait for it to finish")
    key = _fetch_host_key(b.host, b.port)
    if key != b.host_key:
        raise HTTPException(409, f"The server's SSH host key changed since you confirmed it (now {fingerprint(key)})")
    checks, facts = _preflight(ad, b, key)
    bad = [c for c in checks if c["state"] == "fail"]
    if bad:
        raise HTTPException(409, "Checks failed: " + "; ".join(f"{c['label']}: {c['detail']}" for c in bad))
    from .replication import _dc_record_for
    via_rec = _dc_record_for(facts["via"], ad.dc)
    job = _new_job(ad.session.actor if hasattr(ad.session, "actor") else "", f"Add {facts['name']} to {facts['domain']}")
    audit(ad, "replication.add_dc.start", b.host, True, {"name": facts["name"], "via": facts["via"], "site": facts["site"]})
    threading.Thread(target=_run_job, args=(job, ad.session, b, facts, via_rec), daemon=True, name=f"add-dc-{job['id']}").start()
    return {"job": job["id"]}


def _job_view(j: dict, since: int | None):
    """The job without bulky logs; with since=N, also the live-log entries from N on."""
    out = {k: v for k, v in j.items() if k not in ("log", "steps")}
    out["steps"] = [{k: v for k, v in s.items() if k != "log"} | {"has_log": bool(s.get("log"))} for s in j["steps"]]
    log = j.get("log") or []
    out["log_total"] = len(log)
    if since is not None:
        out["log"] = log[max(0, since):]
        out["log_from"] = max(0, since)
    return out


@router.get("/jobs")
def jobs(ad: AD = Depends(ad_dep)):
    with _jlock:
        return {"jobs": sorted((_job_view(j, None) for j in JOBS.values()), key=lambda j: -j["created"])[:10]}


@router.get("/jobs/{jid}")
def job(jid: str, since: int | None = None, ad: AD = Depends(ad_dep)):
    j = JOBS.get(jid)
    if not j:
        raise HTTPException(404, "No such job (jobs are kept in memory until the console restarts)")
    return _job_view(j, since)


@router.get("/jobs/{jid}/steps/{sid}/log")
def step_log(jid: str, sid: str, ad: AD = Depends(ad_dep)):
    j = JOBS.get(jid)
    s = next((x for x in (j or {}).get("steps", []) if x["id"] == sid), None)
    if not s:
        raise HTTPException(404, "No such step")
    return {"label": s["label"], "log": s.get("log") or ""}


@router.get("/options")
def options(ad: AD = Depends(ad_dep)):
    """Defaults for the wizard: sites, the DC to join through."""
    via = ad.info.get("dns_host") or ad.dc["host"]
    return {"domain": ad.info["domain"].lower(), "sites": _sites(ad), "via": via, "via_site": _dc_site(ad, via),
            "join_as": _join_creds(ad)[0] if (ad.session.kind == "ad" or service_account()) else None}
