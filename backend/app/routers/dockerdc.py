"""A Samba domain controller in a Docker container, on a Linux host the administrator names.

This console has no access to Docker itself (whoever broke into it would own the host). It either signs in to the
Docker host over SSH, with credentials that are used for this and not stored, and starts the container there; or it
writes a compose file the administrator starts. Both end with an empty server that answers on SSH with a key made
here. "Add a domain controller" and "Create a new domain" then work on it like on any other server: they name it by
the token of the prepared container, so the private key never passes through the browser.
"""
import ipaddress
import re
import secrets
import shlex
import socket
import threading
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from .. import crypto, db, dcimage, permissions
from ..remote import Remote, RemoteError, fingerprint
from ..sessions import audit, get as get_session

router = APIRouter(prefix="/api/replication/docker-dc", tags=["new-dc"])
KEEP = 30 * 86400

FACTS = r"""
D=""; if docker version >/dev/null 2>&1; then D="docker"; elif sudo -n docker version >/dev/null 2>&1; then D="sudo -n docker"; fi
echo "docker=$D"; echo "has_docker=$(command -v docker)"
if [ -n "$D" ]; then
  echo "version=$($D version --format '{{.Server.Version}}' 2>/dev/null)"
  echo "info=$($D info --format '{{.OperatingSystem}}|{{.OSType}}|{{.SecurityOptions}}' 2>/dev/null)"
  echo "names=$($D ps -a --format '{{.Names}}' 2>/dev/null | tr '\n' ' ')"
  echo "volumes=$($D volume ls --format '{{.Name}}' 2>/dev/null | tr '\n' ' ')"
fi
. /etc/os-release 2>/dev/null; echo "os=$PRETTY_NAME"
echo "host=$(hostname -s 2>/dev/null || hostname)"
echo "ips=$(ip -4 -o addr show scope global 2>/dev/null | awk '$2 !~ /^(docker|br-|veth|virbr|cni|flannel)/ {split($4,a,"/"); print a[1]}' | tr '\n' ' ')"
echo "listen=$( (ss -H -lntu 2>/dev/null || netstat -lntu 2>/dev/null | tail -n +3) | awk '{for(i=1;i<=NF;i++) if ($i ~ /:[0-9]+$/) {print $i; break}}' | sort -u | tr '\n' ' ')"
echo "ntp=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)"
f=/etc/resolv.conf; [ -f /run/systemd/resolve/resolv.conf ] && f=/run/systemd/resolve/resolv.conf
echo "dns=$(awk '/^nameserver/ && $2 !~ /^127\.|:/ {print $2; exit}' $f 2>/dev/null)"
"""


class HostIn(BaseModel):
    host: str
    port: int = 22
    username: str = "root"
    auth: str = "password"
    password: str = ""
    private_key: str = ""
    passphrase: str = ""
    host_key: str = ""             # the Docker host's key, confirmed by the administrator
    name: str                      # the new DC's name
    ip: str = ""                   # which of the host's addresses it uses
    ssh_port: int = 2222
    dns_forwarder: str = ""


class ComposeIn(BaseModel):
    name: str
    ip: str
    ssh_port: int = 2222
    dns_forwarder: str = ""


def _need(request: Request):
    s = get_session(request)
    permissions.require(s, "dcs.add")
    return s


def _name(v: str) -> str:
    v = v.strip().lower()
    if not dcimage.NAME.match(v) or v.isdigit():
        raise HTTPException(400, "The name needs 1 to 15 letters, digits or hyphens, for example dc3")
    return v


def _address(v: str, what="IP address") -> str:
    try:
        ip = ipaddress.IPv4Address(v.strip())
    except ValueError:
        raise HTTPException(400, f"The {what} looks like 10.0.0.10")
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        raise HTTPException(400, f"{v} can't be used as the {what}")
    return str(ip)


def _ssh_port(p: int) -> int:
    from .dcjoin import DC_PORTS
    if not 1 <= p <= 65535 or p in DC_PORTS or p == 22:
        raise HTTPException(400, "Choose another SSH port for the container, such as 2222. 22 belongs to the host, and AD needs some of the others")
    return p


# ------------------------------------------------------------------ prepared containers (their SSH key stays here)
def _prepared() -> dict:
    now = time.time()
    return {k: v for k, v in (db.get_setting("docker_dcs") or {}).items() if now - v["created"] < KEEP}


def _remember(token: str, rec: dict):
    db.set_setting("docker_dcs", {**_prepared(), token: rec})


def resolve(b):
    """NewDcIn / NewDomainIn: fill in where the prepared container is and how to sign in to it."""
    if not getattr(b, "prepared", ""):
        return b
    p = _prepared().get(b.prepared)
    if not p:
        raise HTTPException(404, "That container isn't known here any more. Prepare it again.")
    b.host, b.port, b.username, b.auth, b.sudo = p["ip"], p["port"], "root", "key", False
    b.private_key, b.password, b.passphrase = crypto.decrypt(p["key"]), "", ""
    b.install_packages = False
    b.dns_forwarder = b.dns_forwarder or p.get("forwarder") or ""
    if p.get("host_key"):
        b.host_key = p["host_key"]      # read inside the container itself, over the verified connection to its host
    return b


def about(token: str) -> dict:
    """What a DC's entry remembers about its container, so removing it can say what's left on the host."""
    p = _prepared().get(token) if token else None
    return {"docker": {"container": dcimage.container(p["name"]), "host": p.get("docker_host") or p["ip"]}} if p else {}


def forget(token: str):
    if token:
        db.set_setting("docker_dcs", {k: v for k, v in _prepared().items() if k != token})


def _new_key():
    k = ed25519.Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()).decode(), pub + " directory-admin-center"


# ------------------------------------------------------------------ the Docker host
def _rec(b: HostIn, key: str) -> dict:
    enc = lambda v: crypto.encrypt(v) if v else ""  # noqa: E731
    return {"id": None, "name": b.host, "host": b.host, "type": "samba",
            "ssh": {"enabled": True, "host": b.host, "port": b.port, "username": b.username, "auth": b.auth, "password": enc(b.password),
                    "private_key": enc(b.private_key), "passphrase": enc(b.passphrase), "sudo": False, "host_key": key}}


def _in_the_way(listen: str, ip: str, ports) -> list:
    """Ports in use on this address (or on all of them). Listeners on other addresses, such as systemd-resolved's on 127.0.0.53, don't matter."""
    out = set()
    for item in listen.split():
        addr, _, port = item.rpartition(":")
        addr = addr.split("%")[0].strip("[]")
        if port.isdigit() and int(port) in ports and addr in ("", "*", "0.0.0.0", "::", "127.0.0.1", ip):
            out.add(int(port))
    return sorted(out)


def _check(r: Remote, b: HostIn):
    from . import dcjoin as j
    checks, name = [], _name(b.name)
    f = {}
    for line in r.run(FACTS, sudo=False, timeout=60)["stdout"].splitlines():
        k, _, v = line.partition("=")
        f[k] = v.strip()
    facts = {"docker": f.get("docker", ""), "ips": f.get("ips", "").split(), "name": name}
    system, kind, options = (f.get("info", "") + "||").split("|")[:3]
    if not facts["docker"]:
        j._check(checks, "docker", "Docker", "fail", f"{b.username} may not use Docker. Sign in as root, add the user to the docker group, or allow it passwordless sudo."
                 if f.get("has_docker") else "Docker isn't installed on this host. Install Docker Engine first (docs.docker.com/engine/install).")
        return checks, facts
    if "rootless" in options:
        j._check(checks, "docker", "Docker", "fail", "Docker runs in rootless mode here. A domain controller needs the host's real network and low ports, so it needs normal Docker.")
    elif "Docker Desktop" in system:
        j._check(checks, "docker", "Docker", "fail", "This is Docker Desktop: its containers sit in a hidden virtual machine, where no other computer can reach a DC. Use a Linux host.")
    else:
        j._check(checks, "docker", "Docker", "ok" if kind in ("linux", "") else "fail", f"Docker {f.get('version')} on {f.get('os') or system}")
    c = dcimage.container(name)
    if c in f.get("names", "").split():
        j._check(checks, "name", "Name", "fail", f"There is already a container {c} on this host. Remove it first (docker rm -f {c}) or choose another name.")
    elif any(v.startswith(c + "_") for v in f.get("volumes", "").split()):
        j._check(checks, "name", "Name", "fail", f"Data of an earlier {c} is still on this host. If you don't need it: docker volume rm " + " ".join(f"{c}_{v}" for v, _ in dcimage.VOLUMES))
    elif name == f.get("host", "").lower():
        j._check(checks, "name", "Name", "fail", "The DC needs a name of its own, not the one of the Docker host")
    else:
        j._check(checks, "name", "Name", "ok", f"{name.upper()}, in the container {c}")
    try:
        reached = socket.gethostbyname(b.host)
    except OSError:
        reached = ""
    ip = b.ip.strip() or (reached if reached in facts["ips"] else (facts["ips"] or [""])[0])
    facts["ip"] = ip
    if ip not in facts["ips"]:
        j._check(checks, "ip", "IP address", "fail", f"The host has no address {ip}. It has: {', '.join(facts['ips']) or 'none'}")
    else:
        j._check(checks, "ip", "IP address", "ok", f"{ip}. Make sure it never changes: clients and other DCs will use it.")
        busy = _in_the_way(f.get("listen", ""), ip, j.DC_PORTS | {b.ssh_port})
        j._check(checks, "ports", "Ports free on that address", "fail" if busy else "ok",
                 f"{b.ssh_port} is in use on the host. Choose another SSH port for the container." if busy == [b.ssh_port]
                 else "In use on the host: " + ", ".join(map(str, busy)) + ". Another DNS, web or file server there? A DC needs these ports itself." if busy
                 else f"DNS, Kerberos, LDAP, SMB and the others, and {b.ssh_port} for SSH into the container")
    fwd = b.dns_forwarder.strip() or f.get("dns", "")
    facts["forwarder"] = fwd
    if f.get("ntp") == "no":
        j._check(checks, "time", "Clock", "warn", "The host doesn't synchronize its clock. Kerberos fails when clocks differ by 5 minutes: set up NTP on the host.")
    return checks, facts


@router.post("/check")
def check(b: HostIn, request: Request):
    """Look at the Docker host over SSH. Changes nothing."""
    _need(request)
    from .dcjoin import _fetch_host_key
    _name(b.name), _ssh_port(b.ssh_port)
    if b.ip:
        _address(b.ip)
    key = _fetch_host_key(b.host, b.port)
    if b.host_key and b.host_key != key:
        raise HTTPException(409, f"The host's SSH key changed since you confirmed it (now {fingerprint(key)})")
    try:
        with Remote(_rec(b, key)) as r:
            checks, facts = _check(r, b)
    except RemoteError as e:
        checks, facts = [{"id": "ssh", "label": "Sign in to the Docker host", "state": "fail", "detail": e.message}], {}
    return {"ok": not any(c["state"] == "fail" for c in checks), "checks": checks, "facts": facts, "host_key": key, "fingerprint": fingerprint(key)}


STEPS = [("image", "Build the Samba image on the Docker host"), ("container", "Start the container"), ("ssh", "Sign in to the container")]


@router.post("/create")
def create(b: HostIn, request: Request):
    s = _need(request)
    from . import dcjoin as j
    if not b.host_key:
        raise HTTPException(400, "Run the checks first and confirm the Docker host's SSH key")
    with j._jlock:
        if any(x["state"] == "running" for x in j.JOBS.values()):
            raise HTTPException(409, "Another setup is running; wait for it to finish")
    res = check(b, request)
    bad = [c for c in res["checks"] if c["state"] == "fail"]
    if bad:
        raise HTTPException(409, "Checks failed: " + "; ".join(f"{c['label']}: {c['detail']}" for c in bad))
    f = res["facts"]
    fwd = _address(f["forwarder"], "DNS forwarder") if f["forwarder"] else ""
    job = j._new_job(s.actor, f"Start {f['name'].upper()} in Docker on {b.host}", STEPS, kind="docker")
    audit(s, "replication.docker_dc.start", b.host, True, {"name": f["name"], "ip": f["ip"]})
    threading.Thread(target=_run, args=(job, s, b, f, fwd), daemon=True, name=f"docker-dc-{job['id']}").start()
    return {"job": job["id"]}


def _run(job, session, b: HostIn, facts: dict, fwd: str):
    from . import dcjoin as j
    name, ip, docker = facts["name"], facts["ip"], facts["docker"]
    c, started = dcimage.container(name), False
    try:
        private, public = _new_key()
        with Remote(_rec(b, b.host_key)) as r:
            with j._Step(job, "image") as s:
                res = s.run(r, f"{docker} build --pull -t {dcimage.IMAGE} -", dcimage.dockerfile().encode(), timeout=1800)
                if res["code"] != 0:
                    raise RemoteError("Building the image failed. The Docker host needs internet access for this: " + (res["stderr"] or res["stdout"]).strip()[-500:])
                s["detail"] = "Debian with Samba " + (r.run(f"{docker} run --rm --entrypoint samba {dcimage.IMAGE} -V", sudo=False, timeout=60)["stdout"] or "").replace("Version", "").strip()
            with j._Step(job, "container") as s:
                res = s.run(r, docker + " " + " ".join(shlex.quote(a) for a in dcimage.run_args(name, ip, b.ssh_port, public, fwd)), timeout=120)
                started = True
                if res["code"] != 0:
                    raise RemoteError("Docker couldn't start the container: " + (res["stderr"] or res["stdout"]).strip()[-500:])
                s["detail"] = f"{c}, on the host's network as {ip}. It starts with the host."
            with j._Step(job, "ssh") as s:
                host_key = ""
                for _ in range(20):
                    time.sleep(1.5)
                    out = r.run(f"{docker} exec {c} sh -c 'cat /etc/ssh/ssh_host_ed25519_key.pub && test -s /run/sshd.pid'", sudo=False, timeout=30)
                    if out["code"] == 0:
                        host_key = " ".join(out["stdout"].split()[:2])
                        break
                if not host_key:
                    raise RemoteError("The container didn't start properly: " + r.run(f"{docker} logs --tail 15 {c} 2>&1", sudo=False, timeout=30)["stdout"].strip()[-500:])
                rec = {"name": name, "ip": ip, "port": b.ssh_port, "key": crypto.encrypt(private), "host_key": host_key, "forwarder": fwd, "docker_host": b.host, "created": time.time()}
                probe = {"id": None, "name": name, "host": ip, "type": "samba", "ssh": {"enabled": True, "host": ip, "port": b.ssh_port, "username": "root", "auth": "key",
                                                                                          "private_key": rec["key"], "host_key": host_key}}
                last = ""
                for _ in range(6):
                    try:
                        with Remote(probe) as rc:
                            rc.check("samba -V")
                        break
                    except RemoteError as e:
                        last = e.message
                        time.sleep(1.5)
                else:
                    raise RemoteError(f"The container runs, but this console can't reach it on {ip}:{b.ssh_port} ({last}). Is a firewall on the host in the way?")
                s["detail"] = f"root@{ip}:{b.ssh_port}, with a key only this console has"
        token = secrets.token_urlsafe(16)
        _remember(token, rec)
        job["result"] = {"prepared": token, "name": name.upper(), "host": ip, "container": c}
        job["state"] = "done"
        j.job_say(job, f"Finished: {c} is ready to become a domain controller")
        audit(session, "replication.docker_dc", b.host, True, {"container": c, "ip": ip})
    except Exception as e:  # noqa: BLE001
        job["state"], job["error"] = "failed", getattr(e, "message", None) or getattr(e, "detail", None) or str(e)
        j.job_say(job, f"Stopped: {job['error']}")
        for x in job["steps"]:
            if x["state"] == "pending":
                x["state"] = "skipped"
        if started:   # it was made a moment ago and holds nothing yet, so a retry can start clean
            try:
                with Remote(_rec(b, b.host_key)) as r:
                    r.run(f"{docker} rm -f {c}; {docker} volume rm " + " ".join(f"{c}_{v}" for v, _ in dcimage.VOLUMES), sudo=False, timeout=60)
                j.job_say(job, f"Removed the unfinished container {c}")
            except RemoteError:
                pass
        audit(session, "replication.docker_dc", b.host, False, {"error": job["error"]})
    finally:
        job["finished"] = time.time()


@router.get("/jobs/{jid}")
def job_status(jid: str, request: Request, since: int | None = None):
    _need(request)
    from . import dcjoin as j
    job = j.JOBS.get(jid)
    if not job or job.get("kind") != "docker":
        raise HTTPException(404, "No such job (jobs are kept in memory until the console restarts)")
    return j._job_view(job, since)


@router.get("/jobs/{jid}/steps/{sid}/log")
def step_log(jid: str, sid: str, request: Request):
    _need(request)
    from . import dcjoin as j
    job = j.JOBS.get(jid) or {}
    st = next((x for x in job.get("steps", []) if x["id"] == sid), None) if job.get("kind") == "docker" else None
    if not st:
        raise HTTPException(404, "No such step")
    return {"label": st["label"], "log": st.get("log") or ""}


# ------------------------------------------------------------------ or start it yourself
@router.post("/compose")
def compose(b: ComposeIn, request: Request):
    """A compose file for the administrator to start. It only contains the public half of the key."""
    s = _need(request)
    name, ip, port = _name(b.name), _address(b.ip), _ssh_port(b.ssh_port)
    fwd = _address(b.dns_forwarder, "DNS forwarder") if b.dns_forwarder.strip() else ""
    private, public = _new_key()
    token = secrets.token_urlsafe(16)
    _remember(token, {"name": name, "ip": ip, "port": port, "key": crypto.encrypt(private), "host_key": "", "forwarder": fwd, "docker_host": "", "created": time.time()})
    audit(s, "replication.docker_dc.compose", ip, True, {"name": name})
    return {"prepared": token, "name": name.upper(), "host": ip, "port": port, "container": dcimage.container(name), "compose": dcimage.compose(name, ip, port, public, fwd)}


@router.get("/prepared")
def prepared(request: Request):
    """Containers that wait to become a DC (never their keys)."""
    _need(request)
    return {"items": [{"prepared": k, "name": v["name"].upper(), "host": v["ip"], "port": v["port"], "container": dcimage.container(v["name"]), "docker_host": v.get("docker_host", ""),
                       "created": v["created"], "known_key": bool(v.get("host_key"))} for k, v in sorted(_prepared().items(), key=lambda x: -x[1]["created"])]}


@router.delete("/prepared/{token}")
def forget_prepared(token: str, request: Request):
    s = _need(request)
    if not re.match(r"^[\w-]+$", token) or token not in _prepared():
        raise HTTPException(404, "Not known")
    forget(token)
    audit(s, "replication.docker_dc.forget", "", True)
    return {"ok": True}
