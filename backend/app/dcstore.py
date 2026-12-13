"""Domain controller configuration store (multi-DC support)."""
import ipaddress
import socket
import threading
import time

from . import config, crypto, db

SECRET_SSH_FIELDS = ("password", "private_key", "passphrase")

DEFAULT_SSH = {
    "enabled": False,
    "host": "",
    "port": 22,
    "username": "root",
    "auth": "password",  # password | key
    "password": "",
    "private_key": "",
    "passphrase": "",
    "sudo": False,
    "host_key": "",
    "smb_conf_path": "/etc/samba/smb.conf",
    "sysvol_path": "",  # samba default: /var/lib/samba/sysvol ; windows: C:/Windows/SYSVOL/domain
    "extra_files": ["/etc/krb5.conf", "/etc/hosts", "/etc/resolv.conf"],
}


def _defaults(dc: dict) -> dict:
    d = {
        "name": dc.get("host", ""),
        "domain": "",
        "host": "",
        "port": 636,
        "use_ssl": True,
        "start_tls": False,
        "verify_tls": False,
        "ca_cert": "",
        "type": "samba",
        "default": False,
        "enabled": True,
        "sysvol_access": "auto",  # auto (SMB as the signed-in user, SSH fallback) | smb | ssh
    }
    d.update({k: v for k, v in dc.items() if k != "ssh"})
    ssh = dict(DEFAULT_SSH)
    ssh.update(dc.get("ssh") or {})
    if not ssh.get("host"):
        ssh["host"] = d["host"]
    d["ssh"] = ssh
    return d


def list_dcs(include_disabled=True):
    out = [_defaults(d) for d in db.doc_list("dcs")]
    if not include_disabled:
        out = [d for d in out if d.get("enabled", True)]
    return out


def get_dc(dc_id: int):
    d = db.doc_get("dcs", int(dc_id))
    return _defaults(d) if d else None


_dns_cache: dict = {}
_dns_lock = threading.Lock()


def resolve(host: str) -> frozenset:
    """The IPv4/IPv6 addresses a host name points at (an IP address stands for itself). Cached for a minute."""
    host = (host or "").strip().lower()
    if not host:
        return frozenset()
    try:
        return frozenset({str(ipaddress.ip_address(host))})
    except ValueError:
        pass
    with _dns_lock:
        hit = _dns_cache.get(host)
    if hit and time.time() - hit[0] < 60:
        return hit[1]
    try:
        ips = frozenset(i[4][0] for i in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP))
    except OSError:
        ips = frozenset()
    with _dns_lock:
        _dns_cache[host] = (time.time(), ips)
    return ips


def ambiguous(dc: dict) -> bool:
    """True when the entry's host could be any of several DCs: the domain name itself, or a name with
    several addresses (round-robin). LDAP and SSH may then reach a different DC each time."""
    host = (dc.get("host") or "").lower()
    if host and host == (dc.get("domain") or "").lower():
        return True
    return len({ip for ip in resolve(host) if ":" not in ip}) > 1


def match_host(host: str, dcs: list | None = None):
    """The console entry for a DC that AD names `host` (its dNSHostName). Entries may have been added by IP
    address or another name, so after the exact name this tries the SSH host, then the IP address. Entries
    whose host points at several DCs never match by address: they can't be told apart."""
    host = (host or "").strip().lower()
    if not host:
        return None
    dcs = list_dcs() if dcs is None else dcs
    for key in (lambda d: d.get("host"), lambda d: (d.get("ssh") or {}).get("host")):
        hit = next((d for d in dcs if (key(d) or "").strip().lower() == host), None)
        if hit:
            return hit
    ips = resolve(host)
    if not ips:
        return None
    hits = []
    for d in dcs:
        if ambiguous(d):
            continue
        mine = resolve(d.get("host")) | resolve((d.get("ssh") or {}).get("host"))
        if mine and mine & ips:
            hits.append(d)
    return hits[0] if len(hits) == 1 else None


def default_dc():
    dcs = list_dcs(False)
    for d in dcs:
        if d.get("default"):
            return d
    return dcs[0] if dcs else None


def known_suffixes() -> dict[str, list[str]]:
    """Extra UPN suffixes per domain, as last read from AD: {domain: [suffix, ...]}."""
    return db.get_setting("upn_suffixes", {}) or {}


def remember_suffixes(domain: str, suffixes: list[str]):
    """Keep a copy of a domain's UPN suffixes, so sign-in can route user@suffix before anyone is signed in."""
    known = known_suffixes()
    key = (domain or "").lower()
    if known.get(key) != suffixes:
        known[key] = suffixes
        db.set_setting("upn_suffixes", known)


def dc_for_username(username: str):
    """Pick a DC from the sign-in name when several domains are configured:
    user@domain (exact domain, or a UPN suffix that is a parent/child of it) or
    DOMAIN\\user (matched against a label of the DNS domain, only if unambiguous).
    Returns None when nothing matches, so the caller falls back to the default."""
    dcs = list_dcs(False)
    if len({d.get("domain", "").lower() for d in dcs}) < 2:
        return None
    name = (username or "").strip().lower()
    matches = []
    if "@" in name:
        suffix = name.rsplit("@", 1)[1]
        matches = [d for d in dcs if d["domain"].lower() == suffix]
        if not matches:  # an extra sign-in suffix of one of the domains (UPN suffix)
            owners = {dom for dom, sfx in known_suffixes().items() if suffix in sfx}
            matches = [d for d in dcs if d["domain"].lower() in owners]
        if not matches:
            matches = [d for d in dcs if d["domain"].lower().endswith("." + suffix) or suffix.endswith("." + d["domain"].lower())]
    elif "\\" in name:
        nb = name.split("\\", 1)[0]
        matches = [d for d in dcs if nb in d["domain"].lower().split(".")]
    if len({d["domain"].lower() for d in matches}) != 1:
        return None
    return next((d for d in matches if d.get("default")), matches[0])


def public(dc: dict) -> dict:
    """Copy safe to send to the browser (secrets replaced by flags)."""
    d = dict(dc)
    ssh = dict(d.get("ssh") or {})
    for f in SECRET_SSH_FIELDS:
        ssh["has_" + f] = bool(ssh.get(f))
        ssh[f] = ""
    d["ssh"] = ssh
    return d


def save_dc(data: dict) -> int:
    """Save a DC. Empty secret fields keep the existing stored secret."""
    existing = get_dc(data["id"]) if data.get("id") else None
    d = _defaults(data)
    ssh = d["ssh"]
    for f in SECRET_SSH_FIELDS:
        val = ssh.get(f) or ""
        if val == "" and existing:
            ssh[f] = existing["ssh"].get(f, "")
        elif val == "__clear__":
            ssh[f] = ""
        else:
            ssh[f] = crypto.encrypt(val) if val else ""
    for k in [k for k in list(ssh.keys()) if k.startswith("has_")]:
        ssh.pop(k)
    if existing and not data.get("ssh", {}).get("host_key_reset"):
        # keep pinned host key unless host changed
        if existing["ssh"].get("host") == ssh.get("host") and not ssh.get("host_key"):
            ssh["host_key"] = existing["ssh"].get("host_key", "")
    ssh.pop("host_key_reset", None)
    if d.get("default"):
        for other in list_dcs():
            if other.get("default") and other["id"] != d.get("id"):
                other["default"] = False
                db.doc_save("dcs", other)
    return db.doc_save("dcs", d)


def set_host_key(dc_id: int, key: str):
    d = get_dc(dc_id)
    d["ssh"]["host_key"] = key
    db.doc_save("dcs", d)


def ssh_secret(dc: dict, field: str) -> str:
    return crypto.decrypt(dc["ssh"].get(field, ""))


def bootstrap_from_env():
    if list_dcs() or not config.AD_DCS:
        return
    for i, host in enumerate(config.AD_DCS):
        db.doc_save("dcs", _defaults({
            "name": host.split(".")[0].upper(),
            "domain": config.AD_DOMAIN,
            "host": host,
            "port": config.AD_LDAP_PORT,
            "use_ssl": config.AD_USE_SSL,
            "start_tls": config.AD_START_TLS,
            "verify_tls": config.AD_VERIFY_TLS,
            "type": config.AD_DC_TYPE,
            "default": i == 0,
        }))
