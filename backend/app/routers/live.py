"""Live activity: what is happening in the domain right now.

Over LDAPS (no SSH needed): whether each DC answers and how fast, locked-out accounts, wrong passwords and
recent sign-ins per DC, and every change to the directory as it happens. LDAP has no access to log files,
so a DC's actual logs are followed over SSH (tail -F / journalctl -f) by a background reader that stops by
itself once nobody is watching.
"""
import datetime as dt
import json
import re
import ssl
import socket
import struct
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .. import adutil, db, dcstore, msgraph, permissions, pki, tlsrt
from ..ldapconn import AD, CTRL_SHOW_DELETED, LdapError
from ..remote import Remote, RemoteError
from ..sessions import ad_dep, audit, get as get_session, open_ad_on

router = APIRouter(prefix="/api/live", tags=["live"])


# ------------------------------------------------------------------ summary (LDAPS)
_cache: dict = {}
_cache_lock = threading.Lock()


def _cached(key, seconds, fn):
    """Several tabs (or people) watching shouldn't multiply the load on the DCs."""
    with _cache_lock:
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < seconds:
            return hit[1]
    val = fn()
    with _cache_lock:
        for k in [k for k, v in _cache.items() if time.time() - v[0] > 600]:
            _cache.pop(k, None)
        _cache[key] = (time.time(), val)
    return val


def _ft(e, attr) -> int:
    try:
        return int(adutil.first(e, attr, 0) or 0)
    except (TypeError, ValueError):
        return 0


def _ft_unix(v: int) -> float:
    return v / 1e7 - 11644473600


def _unix_ft(t: float) -> int:
    return int((t + 11644473600) * 1e7)


_certs: dict = {}


def _ldaps_cert_days(dc):
    """Days until the DC's LDAPS certificate expires (looked up at most hourly)."""
    if not dc.get("use_ssl"):
        return None
    hit = _certs.get(dc["id"])
    if hit and time.time() - hit[0] < 3600:
        return hit[1]
    days = None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((dc["host"], int(dc.get("port") or 636)), 4) as sock, ctx.wrap_socket(sock) as tls:
            days = pki.describe(pki.load_certs(tls.getpeercert(binary_form=True))[0])["days_left"]
    except Exception:  # noqa: BLE001
        pass
    _certs[dc["id"]] = (time.time(), days)
    return days


def _one_dc(session, dc, since: float):
    row = {"id": dc["id"], "name": dc["name"], "host": dc["host"], "ok": False, "error": None, "latency_ms": None, "skew": None, "usn": None,
           "ssh": bool(dc["ssh"].get("enabled")), "type": dc.get("type"), "cert_days": None, "bad": [], "signins": []}
    t0 = time.time()
    try:
        ad = open_ad_on(session, dc)
    except LdapError as e:
        row["error"] = e.message
        return row
    try:
        row["latency_ms"] = int((time.time() - t0) * 1000)
        t1 = time.time()
        root = ad.rootdse(["currentTime", "highestCommittedUSN"])
        row["ok"] = True
        row["usn"] = adutil.first(root, "highestCommittedUSN")
        iso = adutil.gentime_to_iso(str(adutil.first(root, "currentTime", "")))
        if iso:
            row["skew"] = int(dt.datetime.fromisoformat(iso).timestamp() - t1)
        # bad passwords and last sign-ins aren't replicated: every DC only knows its own
        dc_now = time.time() + (row["skew"] or 0)
        ft = _unix_ft(dc_now - (time.time() - since))
        for e in ad.search(ad.base, f"(&(objectCategory=person)(objectClass=user)(badPasswordTime>={ft}))",
                           attrs=["sAMAccountName", "badPwdCount", "badPasswordTime", "lockoutTime"], limit=200):
            row["bad"].append({"account": adutil.first(e, "sAMAccountName", ""), "dn": e["dn"], "count": _ft(e, "badPwdCount"),
                               "time": _ft_unix(_ft(e, "badPasswordTime")) - (row["skew"] or 0), "locked": _ft(e, "lockoutTime") > 0})
        for e in ad.search(ad.base, f"(&(objectClass=user)(lastLogon>={ft}))", attrs=["sAMAccountName", "lastLogon", "objectClass"], limit=500):
            row["signins"].append({"account": adutil.first(e, "sAMAccountName", ""), "time": _ft_unix(_ft(e, "lastLogon")) - (row["skew"] or 0),
                                   "computer": "computer" in [c.lower() for c in e["attributes"].get("objectClass", [])]})
        row["signins"] = sorted(row["signins"], key=lambda x: -x["time"])[:100]
    except LdapError as e:
        row["error"] = e.message
    finally:
        ad.close()
    row["cert_days"] = _ldaps_cert_days(dc)
    return row


@router.get("/summary")
def summary(hours: int = 24, ad: AD = Depends(ad_dep)):
    hours = max(1, min(hours, 168))
    s = ad.session

    def build():
        dom = ad.info["domain"].lower()
        dcs = [d for d in dcstore.list_dcs(False) if (d.get("domain") or "").lower() == dom]
        since = time.time() - hours * 3600
        with ThreadPoolExecutor(max_workers=8) as ex:
            rows = list(ex.map(lambda d: _one_dc(s, d, since), dcs))
        # an account is locked until lockoutTime + the policy's duration (0 = until an admin unlocks it)
        head = ad.get(ad.base, ["lockoutDuration", "lockoutThreshold"])
        dur = adutil.interval_to_seconds(adutil.first(head, "lockoutDuration", 0)) if head else 0
        locked = []
        for e in ad.search(ad.base, "(&(objectCategory=person)(objectClass=user)(lockoutTime>=1))",
                           attrs=["sAMAccountName", "displayName", "lockoutTime", "badPwdCount"], limit=500):
            t = _ft_unix(_ft(e, "lockoutTime"))
            if dur and t + dur < time.time() + min((r["skew"] or 0 for r in rows if r["ok"]), default=0):
                continue
            locked.append({"dn": e["dn"], "account": adutil.first(e, "sAMAccountName", ""), "name": adutil.first(e, "displayName", ""), "time": t})
        bad = {}
        for r in rows:
            for b in r.pop("bad"):
                if not b["count"] and not b["locked"]:
                    continue  # they got it right since
                cur = bad.setdefault(b["account"], {"account": b["account"], "dn": b["dn"], "count": 0, "time": 0, "dc": "", "locked": False})
                cur["count"] += b["count"]
                cur["locked"] = cur["locked"] or b["locked"]
                if b["time"] > cur["time"]:
                    cur["time"], cur["dc"] = b["time"], r["name"]
        signins = {}
        for r in rows:
            for x in r.pop("signins"):
                if x["account"] not in signins or x["time"] > signins[x["account"]]["time"]:
                    signins[x["account"]] = {**x, "dc": r["name"]}
        return {"dcs": rows, "locked": sorted(locked, key=lambda x: -x["time"]), "bad": sorted(bad.values(), key=lambda x: -x["time"])[:200],
                "signins": sorted(signins.values(), key=lambda x: -x["time"])[:200], "hours": hours, "now": time.time(), "me": s.username,
                # Samba doesn't count wrong passwords at all when there's no lockout policy
                "counts_bad": bool(head and _ft(head, "lockoutThreshold")) or all(r["type"] == "windows" for r in rows)}

    return _cached(("summary", s.kind, s.username if s.kind == "ad" else "", ad.info["domain"], hours), 8, build)


@router.get("/failures")
def failures(request: Request):
    """Failed console actions in the last 24 hours (for the tile)."""
    get_session(request)
    r = db.query("SELECT COUNT(*) AS n FROM audit WHERE success=0 AND ts>=?", (time.time() - 86400,))
    return {"count": r[0]["n"]}


@router.get("/audit")
def audit_feed(request: Request, after: int = 0, failed: bool = False):
    """Console activity newer than id `after` (first call: the latest 100)."""
    get_session(request)
    where = " AND success=0" if failed else ""
    if after:
        rows = db.query(f"SELECT * FROM audit WHERE id>?{where} ORDER BY id DESC LIMIT 200", (after,))
    else:
        rows = db.query(f"SELECT * FROM audit WHERE 1=1{where} ORDER BY id DESC LIMIT 100")
    for r in rows:
        r["details"] = json.loads(r["details"]) if r["details"] else None
        r["success"] = bool(r["success"])
    top = db.query("SELECT MAX(id) AS m FROM audit")[0]["m"] or 0
    return {"rows": rows, "last": top}


# ------------------------------------------------------------------ things that need attention
@router.get("/attention")
def attention(request: Request, ad: AD = Depends(ad_dep)):
    s = ad.session

    def build():
        items = []

        def add(sev, title, detail="", link=""):
            items.append({"severity": sev, "title": title, "detail": detail, "link": link})

        try:
            from .replication import status as repl_status
            for p in repl_status(request, ad)["problems"]:
                add(p["severity"], p["title"], p.get("detail") or "", "/replication/status")
        except Exception as e:  # noqa: BLE001 - one failing check mustn't hide the others
            add("warning", "Couldn't check replication", getattr(e, "message", None) or getattr(e, "detail", None) or str(e), "/replication/status")
        # passwords and accounts about to expire
        now = time.time()
        try:
            soon, n_pw, pw_names = now + 7 * 86400, 0, []
            for e in ad.search(ad.base, "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
                                        "(!(userAccountControl:1.2.840.113556.1.4.803:=65536)))",
                               attrs=["sAMAccountName", "msDS-UserPasswordExpiryTimeComputed"], limit=5000):
                t = _ft(e, "msDS-UserPasswordExpiryTimeComputed")
                if 0 < t < 0x7FFFFFFFFFFFFFFF and now < _ft_unix(t) < soon:
                    n_pw += 1
                    if len(pw_names) < 8:
                        pw_names.append(adutil.first(e, "sAMAccountName", ""))
            if n_pw:
                add("info", f"{n_pw} password{'s' if n_pw > 1 else ''} expire{'' if n_pw > 1 else 's'} within 7 days", ", ".join(pw_names) + ("…" if n_pw > 8 else ""), "/users")
            acc = [adutil.first(e, "sAMAccountName", "") for e in ad.search(
                ad.base, f"(&(objectCategory=person)(accountExpires>={_unix_ft(now)})(accountExpires<={_unix_ft(soon)}))", attrs=["sAMAccountName"], limit=200)]
            if acc:
                add("info", f"{len(acc)} account{'s' if len(acc) > 1 else ''} expire{'' if len(acc) > 1 else 's'} within 7 days", ", ".join(acc[:8]), "/users")
        except LdapError as e:
            add("warning", "Couldn't check expiring accounts", e.message)
        # certificates
        try:
            d = pki.describe(tlsrt.read_server_chain()[0])
            if d["days_left"] < 21 and (tlsrt.get_config()["mode"] == "uploaded" or d["days_left"] < 7):
                add("error" if d["days_left"] < 7 else "warning", "This console's certificate expires soon", f"{d['days_left']} days left", "/settings/certificate")
        except Exception:  # noqa: BLE001
            pass
        ms = msgraph.get_config()
        if ms["enabled"] and ms["auth"] == "cert" and ms["cert"]:
            left = (dt.datetime.fromisoformat(ms["cert"]["not_after"]) - dt.datetime.now(dt.timezone.utc)).days
            if left < 30:
                add("error" if left < 7 else "warning", "The certificate for Microsoft 365 expires soon" if left >= 0 else "The certificate for Microsoft 365 has expired", "Make a new one and upload it to Entra", "/settings/microsoft")
        for c in db.doc_list("pki_certs"):
            left = (dt.datetime.fromisoformat(c["not_after"]) - dt.datetime.now(dt.timezone.utc)).days
            if not c.get("revoked") and not c.get("replaced_by") and 0 <= left < 30:
                add("error" if left < 7 else "warning", f"The certificate for {c['cn']} expires in {left} days", "", "/certificates/ldaps" if c["profile"] == "dc" else "/certificates")
        pending = [r for r in db.doc_list("pki_requests") if r["status"] == "pending"]
        if pending and permissions.has(s, "certs.issue"):
            add("info", f"{len(pending)} certificate request{'s' if len(pending) > 1 else ''} waiting for approval", "", "/certificates/requests")
        return {"items": sorted(items, key=lambda x: {"error": 0, "warning": 1, "info": 2}[x["severity"]]), "checked": time.time()}

    return _cached(("attention", s.kind, s.username, ad.info["domain"]), 60, build)


# ------------------------------------------------------------------ directory changes as they happen (LDAPS)
# replPropertyMetaData names attributes by number: the high 16 bits pick an OID prefix from a fixed table
# (MS-DRSR 5.16.4), the low bits are the last OID component.
_PREFIX = {0: "2.5.4", 1: "2.5.6", 2: "1.2.840.113556.1.2", 3: "1.2.840.113556.1.3", 8: "2.5.5", 9: "1.2.840.113556.1.4", 10: "1.2.840.113556.1.5",
           19: "0.9.2342.19200300.100", 20: "2.16.840.1.113730.3", 21: "0.9.2342.19200300.100.1", 22: "2.16.840.1.113730.3.1", 24: "2.5.21", 25: "2.5.18"}
_attr_names: dict = {}
_IGNORED = {"name", "cn", "ou", "whenCreated", "instanceType", "objectClass", "objectCategory", "systemFlags"}
QUIET = {"lastLogonTimestamp", "logonCount", "lastLogon", "badPwdCount", "badPasswordTime", "dnsRecord", "dNSTombstoned", "msDS-SupportedEncryptionTypes",
         "operatingSystem", "operatingSystemVersion"}


def _attr_table(ad: AD) -> dict:
    key = ad.info["schema_nc"]
    if key not in _attr_names:
        _attr_names[key] = {adutil.first(e, "attributeID", ""): adutil.first(e, "lDAPDisplayName", "")
                            for e in ad.search(key, "(objectClass=attributeSchema)", attrs=["attributeID", "lDAPDisplayName"], scope="one", limit=10000)}
    return _attr_names[key]


def _changed_attrs(blob: bytes, after: int, names: dict) -> list:
    """Names of the attributes whose last change came after local USN `after`."""
    try:
        version, _, count, _ = struct.unpack_from("<IIII", blob, 0)
        if version != 1 or len(blob) < 16 + count * 48:
            return []
        out = []
        for i in range(count):
            attid = struct.unpack_from("<I", blob, 16 + i * 48)[0]
            local = struct.unpack_from("<Q", blob, 16 + i * 48 + 40)[0]
            if local > after:
                oid = f"{_PREFIX.get(attid >> 16, '?')}.{attid & 0xFFFF}"
                out.append(names.get(oid) or f"attribute {attid}")
        return out
    except struct.error:
        return []


CHANGE_ATTRS = ["objectClass", "name", "sAMAccountName", "displayName", "whenChanged", "whenCreated", "uSNChanged", "uSNCreated", "isDeleted",
                "lastKnownParent", "replPropertyMetaData"]


@router.get("/changes")
def changes(usn: int = 0, host: str = "", ad: AD = Depends(ad_dep)):
    """Directory changes after `usn` on the DC in use. USNs belong to one DC, so the caller sends back which."""
    from .directory import object_kind
    here = ad.info.get("dns_host") or ad.dc["host"]
    top = int(adutil.first(ad.rootdse(["highestCommittedUSN"]), "highestCommittedUSN", 0) or 0)
    fresh = not usn or host != here or usn > top
    start = max(0, top - 400) if fresh else usn
    rows = []
    if top > start:
        names = _attr_table(ad)
        for e in ad.search(ad.base, f"(uSNChanged>={start + 1})", attrs=CHANGE_ATTRS, limit=2000, controls=[CTRL_SHOW_DELETED]):
            created, changed = _ft(e, "uSNCreated"), _ft(e, "uSNChanged")
            meta = e["attributes"].get("replPropertyMetaData") or []
            blob = adutil.encode_value("", meta[0]) if meta and isinstance(meta[0], dict) else b""
            attrs = [a for a in _changed_attrs(blob, start, names) if a not in _IGNORED]
            deleted = str(adutil.first(e, "isDeleted", "")).upper() == "TRUE"
            # with a wide window (first load) "created" means created within it
            kind = "deleted" if deleted else "created" if created > start else "changed"
            name = re.split(r"\n|\\0ADEL:", adutil.first(e, "name", "") or adutil.rdn_value(e["dn"]))[0]
            rows.append({"usn": changed, "what": kind, "type": object_kind(e["attributes"].get("objectClass")), "name": adutil.first(e, "displayName") or name,
                         "account": adutil.first(e, "sAMAccountName", ""), "dn": adutil.first(e, "lastKnownParent", "") if deleted else e["dn"],
                         "time": adutil.gentime_to_iso(adutil.first(e, "whenChanged", "")), "attrs": attrs if kind == "changed" else [],
                         "quiet": kind == "changed" and (not attrs or all(a in QUIET for a in attrs))})
    rows.sort(key=lambda r: -r["usn"])
    return {"usn": top, "host": here, "dc": ad.dc["name"], "reset": fresh, "rows": rows[:300]}


# ------------------------------------------------------------------ logs of a DC, followed over SSH
SIGNIN_LOG = "/var/log/samba/adac-signins.log"
# What each log is; the commands that follow them are the helper's "tail" action (privhelper.py).
SOURCES = {
    "signins": {"label": "Sign-ins"},
    "samba": {"label": "Samba"},
    "service": {"label": "Samba service (systemd)"},
    "system": {"label": "System warnings and errors"},
    "sysvol": {"label": "SYSVOL replication"},
    "ssh": {"label": "SSH sign-ins"},
}
IDLE = 40          # stop following this long after the last poll
MAX_TAILS = 16


class Tail:
    def __init__(self, dc, source):
        self.dc, self.source = dc, source
        self.lines = deque(maxlen=2000)
        self.seq = 0
        self.error = None
        self.alive = True
        self.polled = self.started = time.time()
        self.lock = threading.Lock()
        threading.Thread(target=self._run, daemon=True, name=f"tail-{dc['id']}-{source}").start()

    def _add(self, text):
        with self.lock:
            self.seq += 1
            self.lines.append({"n": self.seq, "t": time.time(), "x": text[:4000]})

    def _run(self):
        chan = None
        try:
            with Remote(self.dc) as r:
                chan = r.client.get_transport().open_session(timeout=10)
                cmd = r.tail_command(self.source)  # also checks the limited helper, before the pty session starts
                chan.get_pty(width=4000, height=50)  # a terminal, so the command ends when we hang up
                chan.exec_command(cmd)
                chan.settimeout(1.0)
                buf = b""
                while time.time() - self.polled < IDLE:
                    try:
                        data = chan.recv(32768)
                    except socket.timeout:
                        if chan.exit_status_ready():
                            break
                        continue
                    if not data:
                        break
                    buf += data
                    *done, buf = buf.split(b"\n")
                    buf = buf[-65536:]
                    for ln in done:
                        self._add(ln.decode("utf-8", "replace").rstrip("\r"))
                if buf.strip():
                    self._add(buf.decode("utf-8", "replace").strip())
                if chan.exit_status_ready() and time.time() - self.polled < IDLE:
                    self.error = "This log isn't available on this DC"
        except RemoteError as e:
            self.error = e.message
        except Exception as e:  # noqa: BLE001
            self.error = str(e) or type(e).__name__
        finally:
            self.alive = False
            if chan is not None:
                try:
                    chan.close()
                except Exception:  # noqa: BLE001
                    pass


_tails: dict = {}
_tails_lock = threading.Lock()


def _tail(dc, source) -> Tail:
    key = (dc["id"], source)
    with _tails_lock:
        for k in [k for k, t in _tails.items() if not t.alive and time.time() - t.polled > IDLE]:
            _tails.pop(k, None)
        t = _tails.get(key)
        if t is None or (not t.alive and time.time() - t.polled > 8):  # dead one: retry, but not in a tight loop
            if sum(1 for x in _tails.values() if x.alive) >= MAX_TAILS:
                raise HTTPException(429, "Too many logs are being watched at once")
            t = _tails[key] = Tail(dc, source)
        return t


def _signin(line: str):
    """One auth_json_audit record from Samba, boiled down; None if the line isn't one."""
    i = line.find("{")
    if i < 0:
        return None
    try:
        j = json.loads(line[i:])
    except ValueError:
        return None
    if j.get("type") == "Authentication":
        a = j.get("Authentication") or {}
        status = a.get("status") or ""
        return {"time": j.get("timestamp"), "account": a.get("clientAccount") or a.get("mappedAccount") or "", "ok": status == "NT_STATUS_OK",
                "status": status, "why": STATUS_TEXT.get(status, status), "from": _addr(a.get("remoteAddress")), "workstation": a.get("workstation") or "",
                "service": " ".join(x for x in (a.get("serviceDescription"), a.get("authDescription")) if x)}
    return None


def _addr(v):
    m = re.match(r"ipv[46]:(.+):\d+$", v or "")
    return m.group(1).strip("[]") if m else (v or "")


STATUS_TEXT = {
    "NT_STATUS_OK": "Signed in", "NT_STATUS_WRONG_PASSWORD": "Wrong password", "NT_STATUS_NO_SUCH_USER": "No such account", "NT_STATUS_ACCOUNT_LOCKED_OUT": "Account locked out",
    "NT_STATUS_ACCOUNT_DISABLED": "Account disabled", "NT_STATUS_PASSWORD_EXPIRED": "Password expired", "NT_STATUS_PASSWORD_MUST_CHANGE": "Must change password first",
    "NT_STATUS_ACCOUNT_EXPIRED": "Account expired", "NT_STATUS_INVALID_LOGON_HOURS": "Outside allowed hours", "NT_STATUS_INVALID_WORKSTATION": "Not allowed on this computer",
}


def _dc_for_logs(dc_id):
    dc = dcstore.get_dc(dc_id)
    if not dc:
        raise HTTPException(404, "Unknown domain controller")
    if dc.get("type") == "windows":
        raise HTTPException(400, "Following logs works on Samba DCs. On a Windows DC, use Event Viewer.")
    if not dc["ssh"].get("enabled"):
        raise HTTPException(409, f"Logs are read over SSH, which isn't set up for {dc['name']} (Settings > Domain controllers)")
    return dc


@router.get("/logs/sources")
def log_sources(request: Request):
    get_session(request)
    return {"sources": [{"id": k, "label": v["label"]} for k, v in SOURCES.items()]}


@router.get("/logs")
def logs(request: Request, dc_id: int, source: str, after: int = 0):
    get_session(request)
    if source not in SOURCES:
        raise HTTPException(400, "Unknown log")
    t = _tail(_dc_for_logs(dc_id), source)
    t.polled = time.time()
    with t.lock:
        reset = after > t.seq  # a new reader started since: its numbering begins again
        rows = [ln for ln in t.lines if reset or ln["n"] > after]
        seq = t.seq
    if source == "signins":
        rows = [{**ln, "ev": ev} for ln in rows if (ev := _signin(ln["x"]))]
    return {"lines": rows, "last": seq, "reset": reset, "alive": t.alive, "error": t.error}


# ------------------------------------------------------------------ live hits: every DC's sign-in log, merged
# Level 3 records sign-ins (Kerberos, NTLM, LDAP binds); level 4 also records each use of a service with a ticket
# (LDAP, SMB2, RPC), which is what Group Policy refreshes, file share access and directory lookups look like.
AUDIT_LEVEL = 4


def _realm_user(account: str, domain: str) -> str:
    """john / LAB\\john / john@LAB.TEST -> john@lab.test (keeps an extra suffix like john@ad.example.org as typed)."""
    a = (account or "").split("\\")[-1]
    if "@" in a:
        name, _, sfx = a.rpartition("@")
        return f"{name}@{sfx.lower()}"
    return f"{a}@{domain.lower()}" if a else ""


def _activity(kind: str, protocol: str, method: str, account: str, ok: bool, dc_names: set) -> str:
    """A plain-language guess at what the client was doing. The DC never sees which program asked."""
    computer = account.endswith("$")
    p = (protocol or "").lower()
    if computer and account[:-1].lower() in dc_names:
        return "DC-to-DC traffic (replication)"
    if kind == "sign-in":
        if not ok:
            return "Failed sign-in"
        if "kerberos" in p:
            return "Computer sign-in (Kerberos)" if computer else "Sign-in (Kerberos)"
        if p == "ldap":
            return "Directory sign-in (LDAP bind)" if "simple" in (method or "").lower() else "Directory sign-in (LDAP)"
        if p in ("smb", "smb2"):
            return "File share sign-in"
        if "netlogon" in p or "samlogon" in p:
            return "Sign-in through a workstation (NTLM)"
        return "Sign-in"
    if p == "ldap":
        return "Group Policy or directory lookup (likely)" if computer else "Directory lookup"
    if p in ("smb", "smb2"):
        return "Group Policy files / SYSVOL (likely)" if computer else "File share or logon script"
    if "rpc" in p:
        return "Computer talking to the DC (RPC)" if computer else "Remote management (RPC)"
    return "Service access"


def _hit(line: str, dc: dict, dc_names: set):
    """One auth_json_audit record as a live hit; None if the line isn't one."""
    i = line.find("{")
    if i < 0:
        return None
    try:
        j = json.loads(line[i:])
    except ValueError:
        return None
    t = j.get("type")
    if t == "Authentication":
        a = j.get("Authentication") or {}
        status = a.get("status") or ""
        raw = a.get("clientAccount") or a.get("mappedAccount") or ""
        hit = {"kind": "sign-in", "ok": status == "NT_STATUS_OK", "why": STATUS_TEXT.get(status, status),
               "protocol": a.get("serviceDescription") or "", "method": a.get("authDescription") or a.get("passwordType") or "",
               "netbios": a.get("becameDomain") or a.get("mappedDomain") or a.get("clientDomain") or "",
               "workstation": a.get("workstation") or "", "ip": _addr(a.get("remoteAddress"))}
    elif t == "Authorization":
        z = j.get("Authorization") or {}
        raw = z.get("account") or ""
        hit = {"kind": "access", "ok": True, "why": "Allowed", "protocol": z.get("serviceDescription") or "",
               "method": z.get("authType") or "", "netbios": z.get("domain") or "", "workstation": "", "ip": _addr(z.get("remoteAddress"))}
    else:
        return None
    account = raw.split("\\")[-1].split("@")[0]
    hit.update({"time": j.get("timestamp"), "account": account, "user": _realm_user(raw, dc.get("domain") or "") if raw else "",
                "realm": (dc.get("domain") or "").upper(), "dc": dc["name"], "dc_id": dc["id"], "computer": account.endswith("$")})
    hit["activity"] = _activity(hit["kind"], hit["protocol"], hit["method"], account, hit["ok"], dc_names)
    return hit


def _recording(dc) -> dict:
    """Whether a DC writes its sign-in log, and at the level that includes service access. Cached for a minute."""
    def read():
        try:
            with Remote(dc) as r:
                m, _ = _global_log_level(r.read_file(dc["ssh"].get("smb_conf_path") or "/etc/samba/smb.conf").decode("utf-8", "replace"))
            on = bool(m and SIGNIN_LOG in m.group(2))
            lvl = re.search(r"auth_json_audit:(\d+)", m.group(2)) if m else None
            return {"on": on, "full": on and bool(lvl) and int(lvl.group(1)) >= AUDIT_LEVEL, "error": None}
        except (RemoteError, OSError) as e:
            return {"on": None, "full": False, "error": getattr(e, "message", str(e))}
    return _cached(("recording", dc["id"]), 60, read)


def _parse_cursor(s: str) -> dict:
    out = {}
    for part in (s or "").split(","):
        k, _, v = part.partition(":")
        if k.isdigit() and v.isdigit():
            out[int(k)] = int(v)
    return out


@router.get("/hits")
def hits(request: Request, cursor: str = ""):
    """New sign-ins and service use on every Samba DC that records them, merged and oldest first."""
    s = get_session(request)
    permissions.require(s, "dcs.manage")
    after = _parse_cursor(cursor)
    dcs = [d for d in dcstore.list_dcs(False) if d.get("type") != "windows" and d["ssh"].get("enabled")]
    dc_names = {d["name"].split(" ")[0].lower() for d in dcstore.list_dcs()} | {d["host"].split(".")[0].lower() for d in dcstore.list_dcs()}
    with ThreadPoolExecutor(max_workers=min(8, len(dcs) or 1)) as ex:
        states = dict(zip([d["id"] for d in dcs], ex.map(_recording, dcs)))
    out, status, nxt = [], [], {}
    for dc in dcs:
        st = states[dc["id"]]
        row = {"id": dc["id"], "name": dc["name"], "recording": st["on"], "full": st["full"], "error": st["error"]}
        if st["on"]:
            try:
                t = _tail(dc, "signins")
            except HTTPException as e:
                row["error"] = e.detail
                status.append(row)
                continue
            t.polled = time.time()
            with t.lock:
                last = after.get(dc["id"], 0)
                reset = last > t.seq
                lines = [ln for ln in t.lines if reset or ln["n"] > last]
                nxt[dc["id"]] = t.seq
            for ln in lines:
                if (h := _hit(ln["x"], dc, dc_names)):
                    out.append({**h, "n": f"{dc['id']}-{ln['n']}"})
            row["error"] = row["error"] or t.error
        status.append(row)
    out.sort(key=lambda h: h.get("time") or "")
    return {"hits": out[-1000:], "cursor": ",".join(f"{k}:{v}" for k, v in nxt.items()), "dcs": status, "me": s.username}


# ------------------------------------------------------------------ Samba's sign-in log
def _global_log_level(conf: str):
    """(match of the [global] 'log level' line, end offset of the '[global]' line) in an smb.conf."""
    g = re.search(r"^[ \t]*\[global\][ \t]*\r?$", conf, re.M | re.I)
    if not g:
        return None, None
    nxt = re.search(r"^[ \t]*\[", conf[g.end():], re.M)
    end = g.end() + nxt.start() if nxt else len(conf)
    m = re.compile(r"^([ \t]*(?:log level|debuglevel)[ \t]*=[ \t]*)(.*?)[ \t]*\r?$", re.M | re.I).search(conf, g.end(), end)
    return m, g.end()


def signin_conf(conf: str, on: bool) -> str:
    m, g_end = _global_log_level(conf)
    if g_end is None:
        raise HTTPException(409, "This DC's smb.conf has no [global] section")
    flag = f"auth_json_audit:{AUDIT_LEVEL}@{SIGNIN_LOG}"
    if m:
        level = re.sub(r"\s*\bauth_json_audit:\S+", "", m.group(2)).strip() or "1"
        return conf[:m.start()] + m.group(1) + (f"{level} {flag}" if on else level) + conf[m.end():]
    return conf[:g_end] + f"\n\tlog level = 1 {flag}" + conf[g_end:] if on else conf


@router.get("/signin-log")
def signin_log_state(request: Request, dc_id: int):
    get_session(request)
    dc = _dc_for_logs(dc_id)
    path = dc["ssh"].get("smb_conf_path") or "/etc/samba/smb.conf"
    with Remote(dc) as r:
        m, _ = _global_log_level(r.read_file(path).decode("utf-8", "replace"))
    on = bool(m and SIGNIN_LOG in m.group(2))
    lvl = re.search(r"auth_json_audit:(\d+)", m.group(2)) if m else None
    return {"on": on, "full": on and bool(lvl) and int(lvl.group(1)) >= AUDIT_LEVEL}


class SigninLogIn(BaseModel):
    dc_id: int
    on: bool


@router.post("/signin-log")
def set_signin_log(b: SigninLogIn, request: Request):
    """Have a Samba DC record every sign-in attempt (its auth_json_audit log) in its own file. Samba's AD service only
    picks up logging settings when it starts, so it is restarted; if it doesn't come back, the old smb.conf is restored."""
    from .dcadmin import _testparm
    s = get_session(request)
    dc = _dc_for_logs(b.dc_id)
    path = dc["ssh"].get("smb_conf_path") or "/etc/samba/smb.conf"
    restarted = True
    try:
        with Remote(dc) as r:
            old = r.read_file(path).decode("utf-8", "replace")
            new = signin_conf(old, b.on)
            if new != old:
                v = _testparm(r, new)
                if not v["ok"]:
                    raise HTTPException(400, "testparm rejected the change:\n" + v["output"][-1500:])
                if b.on:
                    r.root_check("signin-log")
                r.write_config(path, new.encode())
                up = r.root("restart-samba", timeout=180)
                if up["code"] == 3:
                    restarted = False  # Samba isn't run by systemd here: the user restarts it
                elif up["code"] != 0:
                    r.write_config(path, old.encode())
                    r.root("restart-samba", timeout=180)
                    raise RemoteError("Samba didn't start with the new setting, so the old configuration was put back", 502)
    except RemoteError as e:
        audit(s, "live.signin_log", dc["name"], False, {"on": b.on, "error": e.message})
        raise HTTPException(e.status, e.message)
    with _cache_lock:
        _cache.pop(("recording", dc["id"]), None)
    audit(s, "live.signin_log", dc["name"], True, {"on": b.on, "restarted": restarted})
    return {"ok": True, "on": b.on, "restarted": restarted}
