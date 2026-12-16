"""The DNS servers this container uses for every lookup (Settings > DNS).

Docker mounts /etc/resolv.conf into the container. entrypoint.sh hands that file to our user and keeps a copy of
Docker's version, so it can be put back. The file is written in place (it's a mount, so it can't be replaced), and
glibc notices the change by itself. Docker makes a fresh file for a new container, so it's applied at every start.
"""
import ipaddress
import logging
import os
import re
import secrets
import socket
import struct
import time

from . import db

log = logging.getLogger("app.dns")
RESOLV = "/etc/resolv.conf"
ORIGINAL = "/etc/resolv.conf.docker"
MARK = "# Set by Directory Admin Center (Settings > DNS)"
MAX_SERVERS = 3      # glibc ignores more
DEFAULTS = {"servers": [], "search": "", "fallback": True}
NAME = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*$")


def get_config() -> dict:
    return {**DEFAULTS, **(db.get_setting("dns") or {})}


def can_change() -> bool:
    return os.access(RESOLV, os.W_OK)


def _read(path) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _servers_in(text: str) -> list:
    return re.findall(r"^\s*nameserver\s+(\S+)", text, re.M)


def current() -> list:
    """The servers in effect now."""
    return _servers_in(_read(RESOLV))


def docker_servers() -> list:
    return _servers_in(_read(ORIGINAL)) or ([] if MARK in _read(RESOLV) else current())


def effective(cfg) -> list:
    out = list(dict.fromkeys(cfg["servers"]))[:MAX_SERVERS]
    if cfg["fallback"]:
        out += [s for s in docker_servers() if s not in out][:max(0, MAX_SERVERS - len(out))]
    return out


def apply(cfg=None) -> bool:
    """Write the settings into the container. False when it doesn't let us."""
    cfg = cfg or get_config()
    if cfg["servers"]:
        text = MARK + "\n" + (f"search {cfg['search']}\n" if cfg["search"] else "") + "".join(f"nameserver {s}\n" for s in effective(cfg)) + "options timeout:2 attempts:2\n"
    else:
        if MARK not in _read(RESOLV):
            return True  # nothing of ours to undo
        text = _read(ORIGINAL)
        if not text:
            return False
    try:
        with open(RESOLV, "w", encoding="utf-8") as f:
            f.write(text)
    except OSError as e:
        log.warning("Can't change the DNS server of this container: %s", e)
        return False
    from . import dcstore
    with dcstore._dns_lock:
        dcstore._dns_cache.clear()
    log.info("DNS servers: %s", ", ".join(current()))
    return True


# ------------------------------------------------------------------ asking one server directly (for the test)
def _skip_name(buf: bytes, i: int) -> int:
    while True:
        n = buf[i]
        if n == 0:
            return i + 1
        if n & 0xC0:
            return i + 2
        i += 1 + n


RCODES = {1: "said the question is malformed", 2: "failed to answer (SERVFAIL)", 3: "doesn't know this name", 5: "refused to answer this console"}


def ask(server: str, name: str, timeout=3.0) -> dict:
    """{'ok', 'addresses', 'ms', 'error', 'answered'} for an A (then AAAA) lookup of name at exactly this server."""
    t0, found = time.time(), []
    try:
        for qtype in (1, 28):
            qid = secrets.token_bytes(2)
            q = qid + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split(".")) + b"\0" + struct.pack(">HH", qtype, 1)
            fam = socket.AF_INET6 if ":" in server else socket.AF_INET
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.connect((server, 53))  # only this server's replies are accepted
                s.send(q)
                while True:
                    r = s.recv(4096)
                    if r[:2] == qid:
                        break
            flags, qd, an = struct.unpack(">HHH", r[2:8])
            rcode = flags & 15
            if rcode:
                return {"ok": False, "addresses": [], "ms": int((time.time() - t0) * 1000), "answered": True, "error": RCODES.get(rcode, f"answered with error {rcode}")}
            i = 12
            for _ in range(qd):
                i = _skip_name(r, i) + 4
            for _ in range(an):
                i = _skip_name(r, i)
                typ, _cls, _ttl, ln = struct.unpack(">HHIH", r[i:i + 10])
                i += 10
                if typ == qtype and ln in (4, 16):
                    found.append(str(ipaddress.ip_address(r[i:i + ln])))
                i += ln
            if found:
                break
        return {"ok": bool(found), "addresses": found, "ms": int((time.time() - t0) * 1000), "answered": True, "error": "" if found else "has no address for this name"}
    except socket.timeout:
        err = "didn't answer"
    except ConnectionRefusedError:
        err = "doesn't run a DNS service (connection refused)"
    except (OSError, IndexError, struct.error, ValueError) as e:
        err = str(e)
    return {"ok": False, "addresses": [], "ms": None, "answered": False, "error": err}
