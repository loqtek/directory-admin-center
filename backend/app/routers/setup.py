"""First-time setup: connect a domain controller you already have, or create a new domain.

/probe and /connect never change anything on the DC: they read its public rootDSE over LDAPS and store how to
reach it. /new-domain/* turns a fresh Linux server into the first DC of a new domain over SSH; it refuses a
server that already holds a Samba AD database, so an existing DC can't be overwritten.
"""
import re
import shlex
import socket
import ssl
import threading
import time

import ldap3
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from .. import adutil, dcstore, pki
from ..ldapconn import LdapError, connect as ldap_connect, invalidate_info, make_server, probe as ldap_probe
from ..remote import Remote, RemoteError, fingerprint
from ..sessions import audit, get as get_session, require_admin

router = APIRouter(prefix="/api/setup", tags=["setup"])


def _admin(request: Request):
    s = get_session(request)
    require_admin(s)
    return s


# ------------------------------------------------------------------ connect to an existing DC
class ProbeIn(BaseModel):
    host: str
    port: int = 636
    use_ssl: bool = True
    start_tls: bool = False


def _clean_host(h: str) -> str:
    h = re.sub(r"^ldaps?://", "", h.strip(), flags=re.I).rstrip("/")
    if not re.match(r"^[A-Za-z0-9._-]+$|^[0-9a-fA-F:]+$", h):
        raise HTTPException(400, "Enter the DC's name or IP address, for example dc1.example.com")
    return h


def _tls_cert(host: str, port: int):
    """The certificate the DC presents, not verified (shown to the admin)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), 6) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return pki.load_certs(tls.getpeercert(binary_form=True))[0]


def _open(host, port):
    try:
        socket.create_connection((host, port), 3).close()
        return True
    except OSError:
        return False


@router.post("/probe")
def probe(b: ProbeIn, request: Request):
    """Read what a DC says about itself. No credentials, no changes."""
    _admin(request)
    host = _clean_host(b.host)
    dc = dcstore._defaults({"host": host, "port": b.port, "use_ssl": b.use_ssl, "start_tls": b.start_tls})
    p = ldap_probe(dc)
    if not p["ok"]:
        hint = ""
        try:
            socket.getaddrinfo(host, None)
            if b.use_ssl and not _open(host, b.port):
                hint = (f" Port {b.port} (LDAPS) doesn't answer, but 389 does: LDAPS may be off on this DC." if _open(host, 389)
                        else f" Nothing answers on port {b.port}. Is the DC running, and is a firewall in the way?")
        except OSError:
            hint = f" The console can't look up the name {host}. Try its IP address."
        raise HTTPException(503, f"Couldn't reach a domain controller at {host}.{hint} ({p.get('error')})")
    root = p["rootdse"]
    nc = (root.get("defaultNamingContext") or [""])[0]
    if not nc:
        raise HTTPException(409, f"{host} answers, but it isn't an Active Directory domain controller")
    vendor = ""
    try:
        c = ldap3.Connection(make_server(dc), auto_bind=ldap3.AUTO_BIND_NONE, receive_timeout=8, raise_exceptions=False, check_names=False)
        c.open()
        if b.start_tls and not b.use_ssl:
            c.start_tls()
        c.search("", "(objectClass=*)", ldap3.BASE, attributes=["vendorName"])
        vendor = str(((c.response or [{}])[0].get("raw_attributes") or {}).get("vendorName") or "")
        c.unbind()
    except Exception:  # noqa: BLE001 - only used to guess the platform
        pass
    cert = None
    if b.use_ssl:
        try:
            cert = pki.describe(_tls_cert(host, b.port))
        except Exception:  # noqa: BLE001
            cert = None
    dns_host = (root.get("dnsHostName") or [""])[0].lower()
    known = next((d for d in dcstore.list_dcs() if d["host"].lower() in (host.lower(), dns_host)), None)
    return {"host": host, "dns_host": dns_host, "domain": adutil.dn_to_domain(nc).lower(), "base": nc,
            "type": "samba" if "samba" in vendor.lower() else "windows", "latency_ms": p["latency_ms"], "cert": cert,
            "name": (dns_host or host).split(".")[0].upper(), "known": known["name"] if known else None}


class ConnectIn(ProbeIn):
    name: str = ""
    type: str = "samba"
    username: str = ""   # optional: check that this account can sign in; not stored
    password: str = ""


@router.post("/connect")
def connect(b: ConnectIn, request: Request):
    """Add an existing DC to the console. Nothing is installed or changed on it."""
    s = _admin(request)
    info = probe(b, request)
    if info["known"]:
        raise HTTPException(409, f"This DC is already in the console as {info['known']}")
    dc = {"name": b.name.strip() or info["name"], "host": info["host"], "domain": info["domain"], "port": b.port, "use_ssl": b.use_ssl,
          "start_tls": b.start_tls, "type": b.type if b.type in ("samba", "windows") else info["type"],
          "default": not dcstore.list_dcs()}
    # prefer the DC's own name over an IP address when the console can resolve it
    if info["dns_host"] and re.match(r"^[\d.:]+$", info["host"]):
        try:
            if info["host"] in {a[4][0] for a in socket.getaddrinfo(info["dns_host"], None)}:
                dc["host"] = info["dns_host"]
        except OSError:
            pass
    if b.username:
        try:
            ldap_connect(dcstore._defaults(dc), b.username, b.password).unbind()
        except LdapError as e:
            raise HTTPException(400, f"The DC answers, but signing in as {b.username} failed: {e.message}")
    new_id = dcstore.save_dc(dc)
    invalidate_info(new_id)
    audit(s, "setup.connect_dc", dc["host"], True, {"domain": dc["domain"], "type": dc["type"], "id": new_id})
    return {"id": new_id, "name": dc["name"], "host": dc["host"], "domain": dc["domain"]}


# ------------------------------------------------------------------ create a new domain
class NewDomainIn(BaseModel):
    host: str
    port: int = 22
    username: str = "root"
    auth: str = "password"
    password: str = ""
    private_key: str = ""
    passphrase: str = ""
    sudo: bool = False
    realm: str                     # DNS name of the new domain
    netbios: str = ""              # short name (default: first label)
    admin_password: str = ""       # for the domain's Administrator account; not stored
    dns_forwarder: str = ""
    install_packages: bool = True
    host_key: str = ""
    prepared: str = ""             # a container from "In a Docker container" (dockerdc.py) instead of the SSH fields


STEPS = [
    ("install", "Install Samba"),
    ("prepare", "Prepare the server"),
    ("provision", "Create the domain"),
    ("start", "Configure Kerberos and DNS, start Samba"),
    ("register", "Add it to the console"),
    ("verify", "Sign in to the new domain"),
]


def _names(b: NewDomainIn):
    realm = b.realm.strip().lower().rstrip(".")
    return realm, (b.netbios.strip() or realm.split(".")[0]).upper()[:15]


def _pw_problem(pw: str) -> str:
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if len(pw) < 12:
        return "Use at least 12 characters"
    if classes < 3:
        return "Use at least three of: lowercase, uppercase, digits, symbols"
    if "\n" in pw or "\r" in pw:
        return "The password can't contain line breaks"
    return ""


def _preflight(b: NewDomainIn, key: str):
    from . import dcjoin as j
    checks, facts = [], {}
    realm, netbios = _names(b)
    facts.update(domain=realm, netbios=netbios)
    label = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    if not re.match(rf"^{label}(\.{label})+$", realm):
        j._check(checks, "realm", "Domain name", "fail", "Use a DNS name with at least two parts, for example ad.example.com")
    elif not re.match(r"^[A-Z0-9][A-Z0-9-]{0,14}$", netbios):
        j._check(checks, "realm", "Domain name", "fail", "The short (NetBIOS) name needs 1-15 letters, digits or hyphens")
    elif realm.endswith(".local"):
        j._check(checks, "realm", "Domain name", "warn", f"{realm} ({netbios}). Names ending in .local clash with mDNS on Macs and Linux; "
                 "a subdomain of a name you own, such as ad.example.com, is safer. A domain can't be renamed later.")
    else:
        j._check(checks, "realm", "Domain name", "ok", f"{realm} ({netbios}). It can't be renamed later.")
    bad = _pw_problem(b.admin_password)
    j._check(checks, "adminpw", "Administrator password", "fail" if bad else "ok", bad or "Strong enough")
    try:
        r = Remote(j._target_rec(b, key))
    except RemoteError as e:
        j._check(checks, "ssh", "Sign in to the server over SSH", "fail", e.message)
        return checks, facts
    with r:
        f = j._facts(r)
        if f.get("uid") != "0":
            j._check(checks, "ssh", "Sign in to the server over SSH", "fail",
                     f"Signed in as {b.username}, but commands don't run as root. Use root, or tick 'Run commands with sudo'.")
            return checks, facts
        j._check(checks, "ssh", "Sign in to the server over SSH", "ok", f"{b.username}@{b.host} · {f.get('os') or 'unknown OS'}")

        # never touch a server that is already a DC
        listen = j.container_listeners(j._listeners(f.get("listen", "")), f.get("container_ip", ""))
        dc_ports = [x for x in listen if x["port"] in (88, 389, 636)]
        if f.get("provisioned"):
            facts["existing_dc"] = True
            j._check(checks, "fresh", "Not already a domain controller", "fail",
                     "This server already has an Active Directory database. Nothing was changed. Use “Connect to an existing domain controller” instead.")
        elif dc_ports:
            facts["existing_dc"] = True
            j._check(checks, "fresh", "Not already a domain controller", "fail",
                     "Something on this server already answers on a directory port (" + ", ".join(sorted({str(x["port"]) for x in dc_ports}))
                     + "). Nothing was changed. If it's a DC, connect to it instead.")
        else:
            j._check(checks, "fresh", "Not already a domain controller", "ok", "No Active Directory database here")

        name = (f.get("hostname") or "").split(".")[0]
        facts["name"], facts["new_fqdn"] = name.upper(), f"{name.lower()}.{realm}"
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$", name) or name.isdigit():
            j._check(checks, "name", "Server name", "fail", f"The host name '{name}' can't be a DC name (1-15 letters, digits or hyphens). Rename the server first.")
        elif name.upper() == netbios:
            j._check(checks, "name", "Server name", "fail", f"The server and the domain's short name are both {netbios}; they must differ")
        else:
            j._check(checks, "name", "Server name", "ok", f"Becomes {name.upper()} ({facts['new_fqdn']})")

        ips = [i for i in (f.get("ips") or "").split() if ":" not in i and not i.startswith("127.")]
        try:
            target = socket.gethostbyname(b.host)
        except OSError:
            target = ""
        facts["ip"] = f.get("container_ip") or (target if target in ips else (ips[0] if ips else ""))
        facts["container"] = bool(f.get("container_ip"))
        j._check(checks, "ip", "IP address", "ok" if facts["ip"] else "fail",
                 f"{facts['ip']}. Make sure it's fixed (static or a DHCP reservation): clients will use it for DNS." if facts["ip"] else "No IPv4 address found")

        is_deb = "debian" in (f.get("os_id", "") + " " + f.get("os_like", "")).lower() and f.get("apt")
        if f.get("samba_tool") and f.get("samba_bin"):
            j._check(checks, "pkgs", "Samba AD DC software", "ok", f.get("samba_version") or "Installed")
        elif is_deb and b.install_packages:
            j._check(checks, "pkgs", "Samba AD DC software", "warn", "Not installed yet: will be installed with apt")
        else:
            j._check(checks, "pkgs", "Samba AD DC software", "fail", "Samba AD DC isn't installed" + ("" if is_deb else ", and the console can only install it on Debian or Ubuntu"))

        from .. import fscheck
        fs = fscheck.check(r)
        facts["fs"] = fs
        j._check(checks, "fs", "File system supports Samba's ACLs", "warn" if fs.get("ok") is None else "ok" if fs["ok"] else "fail",
                 f"Couldn't test: {fs.get('error')}" if fs.get("ok") is None else fs["summary"] + ("" if fs["ok"] else ". " + "; ".join(fs["problems"])))

        clash, notes = set(), set()
        for x in listen:
            if x["port"] not in j.DC_PORTS or x["port"] in (88, 389, 636):
                continue
            if x["proc"] in ("smbd", "nmbd", "winbindd"):
                notes.add(f"{x['proc']} (file server: will be stopped, the AD service replaces it)")
            elif x["proc"] == "systemd-resolve":
                notes.add("systemd-resolved's DNS stub (will be turned off)")
            else:
                clash.add(f"{x['proc'] or 'unknown program'} on {x['port']}")
        j._check(checks, "ports", "Ports free", "fail" if clash else "warn" if notes else "ok",
                 ("In use: " + ", ".join(sorted(clash)) + ". Stop those first.") if clash else "; ".join(sorted(notes)) or "53, 88, 389, 445 and the other DC ports are free")

        if re.match(rf"^{label}(\.{label})+$", realm):
            hit = (r.run(f"getent hosts {shlex.quote(realm)} | awk '{{print $1; exit}}'")["stdout"] or "").strip()
            if hit:
                j._check(checks, "dup", "Domain name not in use", "warn",
                         f"{realm} already resolves to {hit}. If a domain with this name exists, don't create another: connect to it instead.")
        fwd = b.dns_forwarder.strip() or f.get("nameserver", "")
        if fwd and not re.match(r"^[0-9a-fA-F.:]+$", fwd):
            j._check(checks, "dns", "DNS forwarder", "fail", "Enter an IP address, for example 1.1.1.1")
        else:
            fwd = "" if fwd.startswith("127.0.0.53") else fwd
            facts["dns_forwarder"] = fwd
            j._check(checks, "dns", "DNS forwarder", "ok" if fwd else "warn",
                     f"Names outside {realm} go to {fwd}" if fwd else "None: the DC won't resolve internet names until you set one")
    return checks, facts


def _only_first():
    if dcstore.list_dcs():
        raise HTTPException(409, "The console is already connected to a domain. To add another DC to it, use Replication > Add a domain controller.")


@router.post("/new-domain/preflight")
def nd_preflight(b: NewDomainIn, request: Request):
    _admin(request)
    _only_first()
    from . import dcjoin as j, dockerdc
    known = bool(dockerdc.resolve(b).host_key) and bool(b.prepared)
    key = j._fetch_host_key(b.host, b.port)
    if b.host_key and b.host_key != key:
        raise HTTPException(409, f"The server's SSH host key changed since you confirmed it (now {fingerprint(key)})")
    checks, facts = _preflight(b, key)
    return {"known_key": known, "ok": not any(c["state"] == "fail" for c in checks), "checks": checks, "facts": facts, "host_key": key, "fingerprint": fingerprint(key)}


@router.post("/new-domain/start")
def nd_start(b: NewDomainIn, request: Request):
    s = _admin(request)
    _only_first()
    from . import dcjoin as j, dockerdc
    dockerdc.resolve(b)
    if not b.host_key:
        raise HTTPException(400, "Run the checks first and confirm the server's SSH host key")
    if any(x["state"] == "running" for x in j.JOBS.values()):
        raise HTTPException(409, "A setup is already running; wait for it to finish")
    key = j._fetch_host_key(b.host, b.port)
    if key != b.host_key:
        raise HTTPException(409, f"The server's SSH host key changed since you confirmed it (now {fingerprint(key)})")
    checks, facts = _preflight(b, key)
    bad = [c for c in checks if c["state"] == "fail"]
    if bad:
        raise HTTPException(409, "Checks failed: " + "; ".join(f"{c['label']}: {c['detail']}" for c in bad))
    job = j._new_job(s.actor, f"Create the domain {facts['domain']}", STEPS, kind="domain")
    audit(s, "setup.new_domain.start", b.host, True, {"domain": facts["domain"], "name": facts["name"]})
    threading.Thread(target=_run, args=(job, s, b, facts), daemon=True, name=f"new-domain-{job['id']}").start()
    return {"job": job["id"]}


@router.get("/jobs/{jid}")
def nd_job(jid: str, request: Request, since: int | None = None):
    _admin(request)
    from . import dcjoin as j
    job = j.JOBS.get(jid)
    if not job or job.get("kind") != "domain":
        raise HTTPException(404, "No such job (jobs are kept in memory until the console restarts)")
    return j._job_view(job, since)


@router.get("/jobs/{jid}/steps/{sid}/log")
def nd_step_log(jid: str, sid: str, request: Request):
    _admin(request)
    from . import dcjoin as j
    job = j.JOBS.get(jid) or {}
    st = next((x for x in job.get("steps", []) if x["id"] == sid), None) if job.get("kind") == "domain" else None
    if not st:
        raise HTTPException(404, "No such step")
    return {"label": st["label"], "log": st.get("log") or ""}


@router.get("/jobs")
def nd_jobs(request: Request):
    _admin(request)
    from . import dcjoin as j
    return {"jobs": [j._job_view(x, None) for x in j.JOBS.values() if x.get("kind") == "domain"]}


def _run(job, session, b: NewDomainIn, facts: dict):
    from . import dcjoin as j
    realm, netbios, name, fqdn, ip = facts["domain"], facts["netbios"], facts["name"], facts["new_fqdn"], facts["ip"]
    try:
        with Remote(j._target_rec(b, b.host_key)) as r:
            f = j._facts(r)
            if f.get("samba_tool") and f.get("samba_bin"):
                j._skip(job, "install", "Already installed: " + (f.get("samba_version") or "Samba"))
            else:
                with j._Step(job, "install") as s:
                    res = s.run(r, "export DEBIAN_FRONTEND=noninteractive; apt-get update && "
                                f"(apt-get install -y {j.DEBIAN_PKGS} || apt-get install -y {j.DEBIAN_PKGS_OLD})", timeout=1800)
                    if res["code"] != 0:
                        raise RemoteError("Package installation failed: " + (res["stderr"] or res["stdout"]).strip()[-600:])
                    s["detail"] = "Installed: " + s.run(r, "samba -V")["stdout"].strip()
            with j._Step(job, "prepare") as s:
                ts = time.strftime("%Y%m%d%H%M%S")
                for c in (
                    "if [ -f /var/lib/samba/private/sam.ldb ]; then echo 'This server already has an AD database' >&2; exit 96; fi",
                    "if [ -d /run/systemd/system ]; then for u in smbd nmbd winbind; do systemctl disable --now $u >/dev/null 2>&1; done; "
                    "systemctl mask smbd nmbd winbind >/dev/null 2>&1; else pkill -x smbd; pkill -x nmbd; pkill -x winbindd; fi; true",
                    "if [ -d /run/systemd/system ] && systemctl is-active --quiet systemd-resolved; then mkdir -p /etc/systemd/resolved.conf.d && "
                    "printf '[Resolve]\\nDNSStubListener=no\\n' > /etc/systemd/resolved.conf.d/adac-samba-dc.conf && systemctl restart systemd-resolved; fi; true",
                    f"[ -f /etc/samba/smb.conf ] && mv /etc/samba/smb.conf /etc/samba/smb.conf.adac-{ts}; true",
                    f"[ -f /etc/krb5.conf ] && cp -p /etc/krb5.conf /etc/krb5.conf.adac-{ts}; true",
                    f"cp -pL /etc/resolv.conf /etc/resolv.conf.adac-{ts} 2>/dev/null; true",
                ):
                    res = s.run(r, c)
                    if res["code"] != 0:
                        raise RemoteError((res["stderr"] or res["stdout"]).strip()[-400:] or "Preparing the server failed")
                s["detail"] = f"Stopped file-server services, backed up configs (*.adac-{ts})"
            with j._Step(job, "provision") as s:
                args = (f"domain provision --use-rfc2307 --realm={shlex.quote(realm.upper())} --domain={shlex.quote(netbios)} --server-role=dc "
                        f"--dns-backend=SAMBA_INTERNAL --host-ip={shlex.quote(ip)}"
                        + (f" --option={shlex.quote('dns forwarder = ' + facts['dns_forwarder'])}" if facts.get("dns_forwarder") else "")
                        + j.bind_options(f.get("container_ip", "")))
                # checked again right here: provisioning over an existing database would destroy it
                cmd = ("IFS= read -r ADMINPW; if [ -f /var/lib/samba/private/sam.ldb ]; then echo 'This server already has an AD database' >&2; exit 96; fi; "
                       f"samba-tool {args} --adminpass=\"$ADMINPW\"")
                res = s.run(r, cmd, (b.admin_password + "\n").encode(), timeout=1800, show=f"samba-tool {args} --adminpass=********")
                if res["code"] != 0:
                    raise RemoteError("samba-tool domain provision failed: " + " ".join((res["stderr"] or res["stdout"]).strip().splitlines()[-4:])[-800:])
                s["detail"] = f"Created {realm} ({netbios})"
            with j._Step(job, "start") as s:
                s.run(r, "cp /var/lib/samba/private/krb5.conf /etc/krb5.conf")
                s.run(r, f"rm -f /etc/resolv.conf; printf 'search {realm}\\nnameserver 127.0.0.1\\n' > /etc/resolv.conf && cat /etc/resolv.conf")
                res = s.run(r, "systemctl unmask samba-ad-dc >/dev/null 2>&1; systemctl enable samba-ad-dc && systemctl restart samba-ad-dc"
                            if f.get("systemd") else j.START_SAMBA, timeout=180)
                if res["code"] != 0:
                    raise RemoteError("Samba didn't start: " + (res["stderr"] or res["stdout"]).strip()[-600:])
                for i in range(45):
                    if r.run("timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/636' 2>/dev/null || ss -lnt 2>/dev/null | grep -q ':636 '")["code"] == 0:
                        break
                    if i % 3 == 0:
                        s.say("Waiting for LDAPS (port 636)…")
                    time.sleep(2)
                else:
                    s.run(r, "journalctl -u samba-ad-dc --no-pager -n 40 2>/dev/null || tail -n 40 /var/log/samba/log.samba")
                    raise RemoteError("Samba was started but isn't answering on LDAPS after 90 s. Its log is in the job log.")
                s["detail"] = ("samba-ad-dc service enabled and running" if f.get("systemd") else "Samba runs, and starts with the container" if f.get("container_ip")
                               else "Samba running (no systemd here: make sure it starts at boot)")
                if not f.get("systemd") and not f.get("container_ip"):
                    s["state"] = "warn"
        with j._Step(job, "register") as s:
            try:
                resolves = socket.gethostbyname(fqdn) == ip
            except OSError:
                resolves = False
            host = fqdn if resolves else b.host
            from . import dockerdc
            dc_id = dcstore.save_dc({**dockerdc.about(b.prepared), "name": name, "domain": realm, "host": host, "port": 636, "use_ssl": True, "type": "samba", "default": True,
                                     "ssh": {"enabled": True, "host": b.host, "port": b.port, "username": b.username, "auth": b.auth, "password": b.password,
                                             "private_key": b.private_key, "passphrase": b.passphrase, "sudo": b.sudo, "host_key": b.host_key}})
            dockerdc.forget(b.prepared)
            s["detail"] = f"Added as {name} ({host}) with SSH"
            if not resolves:
                s["state"] = "warn"
                s["detail"] += (f". The console can't resolve {fqdn} yet, so it uses {b.host}. Point the console's DNS at {ip} before adding more DCs.")
        with j._Step(job, "verify") as s:
            last = ""
            for _ in range(10):
                try:
                    ldap_connect(dcstore.get_dc(dc_id), f"Administrator@{realm}", b.admin_password).unbind()
                    s["detail"] = f"Administrator@{realm} can sign in over LDAPS"
                    break
                except LdapError as e:
                    last = e.message
                    time.sleep(3)
            else:
                s["state"] = "warn"
                s["detail"] = f"Couldn't sign in as Administrator@{realm} yet: {last}"
        job["result"] = {"dc_id": dc_id, "name": name, "host": host, "domain": realm, "ip": ip, "username": f"Administrator@{realm}"}
        job["state"] = "done"
        j.job_say(job, f"Finished: {realm} is ready")
        audit(session, "setup.new_domain", realm, True, {"dc": name, "host": host})
    except Exception as e:  # noqa: BLE001
        job["state"] = "failed"
        job["error"] = getattr(e, "message", None) or getattr(e, "detail", None) or str(e)
        j.job_say(job, f"Stopped: {job['error']}")
        for x in job["steps"]:
            if x["state"] == "pending":
                x["state"] = "skipped"
        audit(session, "setup.new_domain", realm, False, {"error": job["error"]})
    finally:
        job["finished"] = time.time()
