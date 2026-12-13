"""DC-side SYSVOL replication for Samba.

Samba replicates the directory (users, groups, GPO objects...) between DCs by itself, but not the
SYSVOL share (GPO files, logon scripts). The usual fix (Samba wiki) is a one-way rsync from the PDC
emulator to the other DCs. This module sets that up *on the DCs*, so replication keeps running
whether or not the console is up; the console only installs it and shows whether it works:

* every other Samba DC gets ``/usr/local/sbin/adac-sysvol-pull``, run by a systemd timer (or cron)
  every few minutes. It pulls SYSVOL from the PDC with rsync over SSH, then runs
  ``samba-tool ntacl sysvolreset`` when something changed (new files need their ACLs) and writes
  a status file the console reads.
* the DC authenticates to the PDC with its own SSH key, which the PDC only accepts for a read-only
  rsync of SYSVOL (forced command ``/usr/local/sbin/adac-sysvol-serve``).

The PDC emulator holds the master copy: GPMC and this console edit GPOs there.
"""
import datetime as dt
import shlex
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import db
from ..ldapconn import AD
from ..remote import Remote, RemoteError
from ..sessions import ad_dep, audit

router = APIRouter(prefix="/api/replication/sysvol-repl", tags=["sysvol-replication"])

STATE = "/var/lib/samba/adac-sysvol"
CONF = "/etc/adac-sysvol-pull.conf"
PULL = "/usr/local/sbin/adac-sysvol-pull"
SERVE = "/usr/local/sbin/adac-sysvol-serve"

# v2: remembers a failed sysvolreset (need_reset) until one succeeds. v1 only tried it on runs that copied
# something, so the next run (nothing to copy) reported success although the permissions were never set.
PULL_VERSION = "adac-sysvol-pull v2"

PULL_SCRIPT = r"""#!/bin/sh
# Managed by Directory Admin Center: SYSVOL replication for Samba DCs.
# __VERSION__
# Pulls SYSVOL from the PDC emulator (the master copy) and re-applies the
# SYSVOL permissions when something changed. Settings: /etc/adac-sysvol-pull.conf
. /etc/adac-sysvol-pull.conf
STATE=/var/lib/samba/adac-sysvol
mkdir -p "$STATE"
exec 9>"$STATE/lock"
if [ -n "$LOCK_WAIT" ]; then flock -w "$LOCK_WAIT" 9 || exit 75; else flock -n 9 || exit 0; fi
start=$(date -u +%s)
rsync -rlt --delete --itemize-changes --timeout=120 \
  -e "ssh -i $STATE/id_ed25519 -p $PORT -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$STATE/known_hosts -o HostKeyAlias=adac-pdc -o ConnectTimeout=15" \
  "$SSH_USER@$SOURCE:$SRC_PATH/" "$DST_PATH/" >"$STATE/last.log" 2>&1
rc=$?
changed=$(grep -c '^[<>ch*]' "$STATE/last.log")
# new files need their permissions; keep trying on every run until that has worked
[ "$changed" -gt 0 ] && : >"$STATE/need_reset"
if [ "$rc" -eq 0 ] && [ -e "$STATE/need_reset" ]; then
  if samba-tool ntacl sysvolreset >>"$STATE/last.log" 2>&1; then rm -f "$STATE/need_reset"; else rc=90; fi
fi
end=$(date -u +%s)
printf 'time=%s\nrc=%s\nchanged=%s\nduration=%s\nsource=%s\n' "$end" "$rc" "$changed" "$((end-start))" "$SOURCE_NAME" >"$STATE/status.tmp"
mv "$STATE/status.tmp" "$STATE/status"
[ "$rc" -eq 0 ] && echo "$end" >"$STATE/last_ok"
exit $rc
""".replace("__VERSION__", PULL_VERSION)

# Forced command for the DCs' keys on the PDC: allows exactly "rsync --server --sender ... <SYSVOL>"
SERVE_SCRIPT = r"""#!/bin/sh
# Managed by Directory Admin Center: read-only rsync access to SYSVOL for the other DCs.
SYSVOL="__SYSVOL__"
set -f
set -- $SSH_ORIGINAL_COMMAND
bad=""; path=""
[ "$1" = rsync ] && [ "$2" = --server ] && [ "$3" = --sender ] || bad=1
for a in "$@"; do
  case "$a" in
    rsync|--server|--sender|.) ;;
    --timeout=*) case "${a#--timeout=}" in ''|*[!0-9]*) bad=1;; esac ;;
    --*) bad=1 ;;
    -*) o="${a#-}"; o="${o%%e*}"
        case "$o" in *s*) bad=1;; esac
        case "${a#-}" in *[!A-Za-z0-9.]*) bad=1;; esac ;;
    "$SYSVOL"|"$SYSVOL"/) path=1 ;;
    *) bad=1 ;;
  esac
done
if [ -n "$bad" ] || [ -z "$path" ]; then
  echo "adac-sysvol: only a read-only rsync of $SYSVOL is allowed" >&2
  exit 1
fi
exec "$@"
"""

DEFAULT_INTERVAL = 5


# ------------------------------------------------------------------ helpers
def _settings() -> dict:
    return db.get_setting("sysvol_repl") or {}


def _save_settings(v: dict):
    db.set_setting("sysvol_repl", v)


def _sysvol_path(r: Remote) -> str:
    res = r.run("testparm -s --section-name=sysvol --parameter-name=path 2>/dev/null")
    p = (res["stdout"] or "").strip().splitlines()
    p = p[-1].strip() if p else ""
    return p if p.startswith("/") else "/var/lib/samba/sysvol"


def _has(r: Remote, cmd: str) -> bool:
    return r.run(f"command -v {cmd} >/dev/null 2>&1")["code"] == 0


def _ensure_rsync(r: Remote, host: str):
    if _has(r, "rsync"):
        return
    if _has(r, "apt-get"):
        r.check("DEBIAN_FRONTEND=noninteractive apt-get install -y rsync >/dev/null 2>&1 || "
                "(apt-get update >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y rsync)", timeout=600)
    elif _has(r, "dnf"):
        r.check("dnf install -y rsync", timeout=600)
    else:
        raise RemoteError(f"rsync isn't installed on {host}; install it and try again.", 409)


def _scheduler(r: Remote) -> str:
    if r.run("[ -d /run/systemd/system ]")["code"] == 0:
        return "systemd"
    if (_has(r, "cron") or _has(r, "crond")) and r.run("[ -d /etc/cron.d ]")["code"] == 0:
        return "cron"
    return ""


def _key_comment(dc_rec) -> str:
    return f"adac-sysvol@{dc_rec['host'].split('.')[0].lower()}"


def _pdc(ad: AD):
    from .sysvolsync import _domain_dcs, _pdc_host
    from .replication import _dc_record_for
    host = _pdc_host(ad)
    if not host:
        raise HTTPException(409, "Couldn't find the PDC emulator")
    return host, _dc_record_for(host, ad.dc), _domain_dcs(ad)


def _need_ssh(rec, what):
    if rec.get("type") == "windows":
        raise HTTPException(400, f"{rec['host']} is a Windows DC: SYSVOL is replicated by DFS-R there")
    if not rec.get("id"):
        raise HTTPException(409, f"No console entry is for {rec['host']} ({what}). In Settings > Domain controllers, add it, "
                                 "or set the host of the entry for that DC to this name or its IP address.")
    if not (rec.get("ssh") or {}).get("enabled"):
        raise HTTPException(409, f"Needs SSH to {rec['host']} ({what}). Add it in Settings > Domain controllers.")


def _need_root(rec, what):
    """Jobs that install software or change system files can't run through the limited helper."""
    from ..remote import privilege_of
    if privilege_of(rec.get("ssh") or {}) == "helper":
        raise HTTPException(403, f"{what} needs full root on {rec['name']}: its SSH account only has the limited helper. "
                                 "Use root or an account with full sudo for this (Settings > Domain controllers), then switch back.")


def _install_pull(r: Remote):
    """(Re)install the pull script and make its next run re-apply the permissions. Replaced with mv, since
    the timer may be running the old one right now."""
    r.write_file(PULL + ".new", PULL_SCRIPT.encode(), backup=False)
    r.check(f"chmod 755 {PULL}.new && mv -f {PULL}.new {PULL} && mkdir -p {STATE} && : > {STATE}/need_reset")


def _is_current(r: Remote) -> bool:
    return r.run(f"grep -qF {shlex.quote(PULL_VERSION)} {PULL}")["code"] == 0


# ------------------------------------------------------------------ status
def _read_status(rec: dict) -> dict:
    out = {"installed": False}
    with Remote(rec) as r:
        res = r.root("sysvol-status", PULL_VERSION)  # its state files are root's
    parts = (res["stdout"] or "").split("@@")
    parts += [""] * (7 - len(parts))
    conf = dict(l.split("=", 1) for l in parts[0].strip().splitlines() if "=" in l)
    st = dict(l.split("=", 1) for l in parts[1].strip().splitlines() if "=" in l)
    conf = {k: v.strip().strip("'\"") for k, v in conf.items()}
    out["installed"] = bool(conf) and bool(parts[4].strip())
    out["scheduler"] = parts[4].strip()
    out["source"] = conf.get("SOURCE_NAME") or conf.get("SOURCE")
    out["interval"] = int(conf.get("INTERVAL") or DEFAULT_INTERVAL)
    now = int(parts[5].strip() or 0)
    if st:
        out["last_run"] = int(st.get("time") or 0)
        out["rc"] = int(st.get("rc") or 0)
        out["changed"] = int(st.get("changed") or 0)
        out["duration"] = int(st.get("duration") or 0)
    last_ok = parts[2].strip()
    out["last_ok"] = int(last_ok) if last_ok.isdigit() else None
    out["log"] = parts[3].strip()[-3000:]
    out["clock"] = now
    out["current"] = "current" in parts[6]
    out["need_reset"] = "need_reset" in parts[6]
    return out


def _state(info: dict) -> tuple[str, str]:
    if not info.get("installed"):
        return "off", "Not set up"
    if not info.get("last_run"):
        return "pending", "Set up; hasn't run yet"
    age = info["clock"] - info["last_run"]
    if info.get("rc"):
        return "error", _rc_text(info["rc"], info.get("log", ""))
    if age > info["interval"] * 60 * 3 + 120:
        return "stale", f"Last ran {age // 60} min ago (expected every {info['interval']} min): the timer may have stopped"
    if not info.get("current", True):
        return "unverified", ("The files match the PDC, but their permissions aren't confirmed: this DC runs an older job "
                              "that forgets a failed permissions step. Run now updates the job and finds out.")
    if info.get("need_reset"):
        return "unverified", "The files match the PDC, but their permissions haven't been applied yet. Run now does it."
    return "ok", "In sync with the PDC emulator" + (f" ({info['changed']} change(s) on the last run)" if info.get("changed") else "")


def _rc_text(rc: int, log: str) -> str:
    last = next((l for l in reversed(log.splitlines()) if l.strip()), "")
    if rc == 90 and ("posix ACLs" in log or "posix acl" in log.lower()):
        return ("Files were pulled, but this DC's disk can't store Samba's ACLs, so permissions can't be applied "
                "(typical for Proxmox LXC containers and ZFS). See How to fix.")
    if rc == 90:
        return "Files were pulled but 'samba-tool ntacl sysvolreset' failed"
    if rc == 255 or "Permission denied" in log or "Host key verification failed" in log:
        return f"Couldn't sign in to the PDC over SSH: {last}"
    if rc in (10, 12, 30, 35):
        return f"Couldn't reach the PDC (rsync code {rc}): {last}"
    return f"rsync failed (code {rc}): {last}"


@router.get("")
def status(ad: AD = Depends(ad_dep)):
    pdc_host, pdc_rec, dcs = _pdc(ad)
    from .replication import _dc_record_for

    def one(d):
        row = {"name": d["name"], "host": d["host"], "type": d["type"], "ssh": d["ssh"], "configured": d["configured"],
               "is_pdc": d["host"].lower() == pdc_host.lower()}
        if d["type"] == "windows":
            return {**row, "state": "windows", "detail": "Windows DCs replicate SYSVOL with DFS-R"}
        if row["is_pdc"]:
            return {**row, "state": "source", "detail": "Master copy: the other DCs pull SYSVOL from here"}
        if not d["ssh"]:
            return {**row, "state": "unknown", "detail": "No SSH configured for this DC, so its status can't be read"}
        try:
            info = _read_status(_dc_record_for(d["host"], ad.dc))
        except RemoteError as e:
            return {**row, "state": "unknown", "detail": f"Couldn't read the status over SSH: {e.message}"}
        st, detail = _state(info)
        if info.get("installed") and info.get("source") and info["source"].lower() != pdc_host.lower():
            st, detail = "error", (f"Pulls from {info['source']}, but the PDC emulator is now {pdc_host}. "
                                   "Set it up again to follow the new PDC.")
        return {**row, **info, "state": st, "detail": detail}

    with ThreadPoolExecutor(max_workers=min(6, len(dcs) or 1)) as ex:
        rows = list(ex.map(one, dcs))
    samba = [r for r in rows if r["type"] != "windows" and not r["is_pdc"]]
    on = [r for r in samba if r["state"] in ("ok", "pending", "error", "stale", "unverified")]
    return {"pdc": pdc_host, "dcs": rows, "enabled": bool(on),
            "all_ok": bool(samba) and all(r["state"] == "ok" for r in samba)}


# ------------------------------------------------------------------ enable / disable / run
class HostIn(BaseModel):
    host: str
    interval: int = DEFAULT_INTERVAL


def enable_on(ad: AD, host: str, interval: int = DEFAULT_INTERVAL, step=None) -> dict:
    """Install the pull job on `host` (a non-PDC Samba DC with SSH) and run it once.
    step: a job step to narrate into (live log), optional."""
    from .replication import _dc_record_for
    from .. import fscheck
    say = step.say if step is not None else (lambda t: None)
    pdc_host, pdc_rec, dcs = _pdc(ad)
    if host.lower() == pdc_host.lower():
        raise HTTPException(400, f"{host} is the PDC emulator: it holds the master copy and doesn't pull")
    if host.lower() not in {d["host"].lower() for d in dcs}:
        raise HTTPException(400, f"{host} is not a DC of this domain (yet)")
    interval = max(1, min(int(interval or DEFAULT_INTERVAL), 60))
    rec = _dc_record_for(host, ad.dc)
    _need_ssh(rec, "the DC that pulls")
    _need_ssh(pdc_rec, "the PDC emulator, to allow the DC's key")
    _need_root(rec, "Setting up SYSVOL replication")
    _need_root(pdc_rec, "Setting up SYSVOL replication (on the PDC emulator)")
    comment = _key_comment(rec)
    try:
        # 1. the DC: tools, its own key
        with Remote(rec) as r:
            say(f"Checking {host}: tools, scheduler, and whether its disk can hold Samba's ACLs")
            fs = fscheck.check(r)
            if fs.get("ok") is False:
                raise RemoteError(f"{host}: {fs['summary']}. {'; '.join(fs['problems'])}. Every pull would fail at "
                                  "'samba-tool ntacl sysvolreset'. Use 'How to fix' on Replication > SYSVOL replication.", 409)
            if not _has(r, "flock"):
                raise RemoteError(f"'flock' (util-linux) is missing on {host}", 409)
            sched = _scheduler(r)
            if not sched:
                raise RemoteError(f"{host} has neither systemd nor cron, so nothing can run the replication on a schedule.", 409)
            _ensure_rsync(r, host)
            dst = _sysvol_path(r)
            say(f"{fs.get('summary', 'File system not checked')}; scheduler: {sched}; SYSVOL at {dst}")
            r.check(f"mkdir -p {STATE} && chmod 700 {STATE} && "
                    f"([ -f {STATE}/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -C {comment} -f {STATE}/id_ed25519)")
            pub = r.check(f"cat {STATE}/id_ed25519.pub")["stdout"].strip()
            say(f"{host} has its own SSH key for reading SYSVOL ({comment})")
        # 2. the PDC: serve script, the key (forced command), its host key for the DC
        say(f"Allowing that key on the PDC emulator {pdc_host}, for a read-only copy of SYSVOL only")
        with Remote(pdc_rec) as p:
            _ensure_rsync(p, pdc_host)
            src = _sysvol_path(p)
            prl = p.run("sshd -T 2>/dev/null | grep -i '^permitrootlogin'")["stdout"].strip().lower()
            if prl.endswith(" no"):
                raise RemoteError(f"{pdc_host} doesn't allow root to sign in over SSH (PermitRootLogin no). Allow "
                                  "'PermitRootLogin prohibit-password' (keys only) so DCs can read SYSVOL.", 409)
            p.write_file(SERVE, SERVE_SCRIPT.replace("__SYSVOL__", src).encode(), backup=False)
            p.check(f"chmod 755 {SERVE}")
            line = (f'command="{SERVE}",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding {pub}')
            p.check("mkdir -p /root/.ssh && chmod 700 /root/.ssh && touch /root/.ssh/authorized_keys && "
                    f"grep -v {shlex.quote(' ' + comment)}'$' /root/.ssh/authorized_keys > /root/.ssh/.adac.tmp; "
                    f"printf '%s\\n' {shlex.quote(line)} >> /root/.ssh/.adac.tmp && "
                    "cat /root/.ssh/.adac.tmp > /root/.ssh/authorized_keys && rm -f /root/.ssh/.adac.tmp && "
                    "chmod 600 /root/.ssh/authorized_keys")
            hk = p.check("for t in ed25519 ecdsa rsa; do f=/etc/ssh/ssh_host_${t}_key.pub; "
                         "[ -f $f ] && { cut -d' ' -f1,2 $f; break; }; done")["stdout"].strip()
            if not hk:
                raise RemoteError(f"Couldn't read {pdc_host}'s SSH host key", 502)
        ssh = pdc_rec.get("ssh") or {}
        conf = (f"SOURCE={shlex.quote(ssh.get('host') or pdc_host)}\nSOURCE_NAME={shlex.quote(pdc_host)}\n"
                f"PORT={int(ssh.get('port') or 22)}\nSSH_USER=root\nSRC_PATH={shlex.quote(src)}\n"
                f"DST_PATH={shlex.quote(dst)}\nINTERVAL={interval}\n")
        # 3. the DC: script, config, schedule, first run
        with Remote(rec) as r:
            r.write_file(f"{STATE}/known_hosts", f"adac-pdc {hk}\n".encode(), backup=False)
            r.write_file(CONF, conf.encode(), backup=False)
            _install_pull(r)
            r.check(f"chmod 644 {CONF}")
            if sched == "systemd":
                r.write_file("/etc/systemd/system/adac-sysvol-pull.service", (
                    "[Unit]\nDescription=SYSVOL replication from the PDC emulator (Directory Admin Center)\n"
                    "After=network-online.target samba-ad-dc.service\n\n[Service]\nType=oneshot\n"
                    f"ExecStart={PULL}\n").encode(), backup=False)
                r.write_file("/etc/systemd/system/adac-sysvol-pull.timer", (
                    "[Unit]\nDescription=SYSVOL replication every few minutes (Directory Admin Center)\n\n"
                    f"[Timer]\nOnBootSec=2min\nOnUnitActiveSec={interval}min\nAccuracySec=30s\n\n"
                    "[Install]\nWantedBy=timers.target\n").encode(), backup=False)
                r.check("systemctl daemon-reload && systemctl enable --now adac-sysvol-pull.timer")
            else:
                r.write_file("/etc/cron.d/adac-sysvol-pull",
                             f"# Directory Admin Center: SYSVOL replication\n*/{interval} * * * * root {PULL} >/dev/null 2>&1\n".encode(),
                             backup=False)
                r.check("chmod 644 /etc/cron.d/adac-sysvol-pull")
            say(f"Installed {PULL}, run by {sched} every {interval} min. First pull from {pdc_host} now:")
            cmd = f"LOCK_WAIT=600 {PULL}; rc=$?; cat {STATE}/last.log; exit $rc"
            first = step.run(r, cmd, timeout=900, show=PULL) if step is not None else r.run(cmd, timeout=900)
        info = _read_status(rec)
    except RemoteError as e:
        audit(ad, "sysvol_repl.enable", host, False, {"error": e.message})
        raise HTTPException(e.status, e.message)
    st, detail = _state(info)
    s = _settings()
    s[host.lower()] = {"interval": interval, "source": pdc_host, "since": dt.datetime.now(dt.timezone.utc).isoformat()}
    _save_settings(s)
    audit(ad, "sysvol_repl.enable", host, first["code"] == 0, {"source": pdc_host, "interval": interval, "scheduler": sched})
    return {"ok": first["code"] == 0, "host": host, "state": st, "detail": detail, "scheduler": sched, **info}


@router.post("/enable")
def enable(body: HostIn, ad: AD = Depends(ad_dep)):
    return enable_on(ad, body.host, body.interval)


@router.get("/fs-check")
def fs_check(host: str, ad: AD = Depends(ad_dep)):
    """Can this DC's disk hold Samba's ACLs? With the exact commands to fix it (Proxmox LXC / VM / other)."""
    from .replication import _dc_record_for
    from .. import fscheck
    rec = _dc_record_for(host, ad.dc)
    _need_ssh(rec, "to check its file system")
    _need_root(rec, "Checking its disk for Samba's ACLs")
    try:
        with Remote(rec) as r:
            return {"host": host, **fscheck.check(r)}
    except RemoteError as e:
        raise HTTPException(e.status, e.message)


@router.post("/enable-all")
def enable_all(body: dict | None = None, ad: AD = Depends(ad_dep)):
    interval = int((body or {}).get("interval") or DEFAULT_INTERVAL)
    pdc_host, _, dcs = _pdc(ad)
    out = []
    for d in dcs:
        if d["type"] == "windows" or d["host"].lower() == pdc_host.lower():
            continue
        try:
            out.append(enable_on(ad, d["host"], interval))
        except HTTPException as e:
            out.append({"ok": False, "host": d["host"], "state": "error", "detail": e.detail})
    return {"ok": all(r["ok"] for r in out), "results": out}


def installed_on(rec: dict) -> bool:
    try:
        with Remote(rec) as r:
            return r.run(f"[ -x {PULL} ]")["code"] == 0
    except RemoteError:
        return False


@router.post("/disable")
def disable(body: HostIn, ad: AD = Depends(ad_dep)):
    return disable_on(ad, body.host)


def disable_on(ad: AD, host: str, withdraw_only: bool = False) -> dict:
    """Remove the pull job from `host` and its key from the PDC. withdraw_only: the DC itself is
    unreachable (e.g. removed as dead): only withdraw its key on the PDC and forget it."""
    from .replication import _dc_record_for
    rec = _dc_record_for(host, ad.dc)
    comment = _key_comment(rec)
    withdrawn = False
    try:
        if not withdraw_only:
            _need_ssh(rec, "to remove the job")
            _need_root(rec, "Removing SYSVOL replication")
            with Remote(rec) as r:
                r.run("systemctl disable --now adac-sysvol-pull.timer >/dev/null 2>&1; "
                      "rm -f /etc/systemd/system/adac-sysvol-pull.timer /etc/systemd/system/adac-sysvol-pull.service "
                      f"/etc/cron.d/adac-sysvol-pull {PULL} {CONF}; systemctl daemon-reload >/dev/null 2>&1; "
                      f"rm -rf {STATE}")
        try:  # withdraw the DC's key from the PDC (best effort)
            pdc_host, pdc_rec, _ = _pdc(ad)
            from ..remote import privilege_of
            if pdc_rec.get("id") and (pdc_rec.get("ssh") or {}).get("enabled") and privilege_of(pdc_rec["ssh"]) != "helper":
                with Remote(pdc_rec) as p:
                    p.run("f=/root/.ssh/authorized_keys; [ -f $f ] || exit 0; "
                          f"grep -v {shlex.quote(' ' + comment)}'$' $f > $f.adac.tmp; cat $f.adac.tmp > $f; rm -f $f.adac.tmp")
                withdrawn = True
        except (HTTPException, RemoteError):
            pass
    except RemoteError as e:
        audit(ad, "sysvol_repl.disable", host, False, {"error": e.message})
        raise HTTPException(e.status, e.message)
    s = _settings()
    s.pop(host.lower(), None)
    _save_settings(s)
    audit(ad, "sysvol_repl.disable", host, True, {"key_withdrawn": withdrawn, "dc_untouched": withdraw_only})
    return {"ok": True, "key_withdrawn": withdrawn}


@router.post("/run")
def run_now(body: HostIn, ad: AD = Depends(ad_dep)):
    """Run the DC's pull job right now (the same job its timer runs) and return the result."""
    from .replication import _dc_record_for
    rec = _dc_record_for(body.host, ad.dc)
    _need_ssh(rec, "to run the job")
    try:
        with Remote(rec) as r:
            if r.run(f"[ -x {PULL} ]")["code"] != 0:
                raise HTTPException(409, f"SYSVOL replication isn't set up on {body.host}")
            if not _is_current(r) and r.privilege != "helper":  # an older job is updated in passing (needs full root)
                _install_pull(r)
            if r.root("sysvol-pull", timeout=900)["code"] == 75:
                raise HTTPException(409, f"A replication run is still busy on {body.host}; try again in a few minutes")
        info = _read_status(rec)
    except RemoteError as e:
        raise HTTPException(e.status, e.message)
    st, detail = _state(info)
    audit(ad, "sysvol_repl.run", body.host, st == "ok", {"changed": info.get("changed"), "rc": info.get("rc")})
    return {"host": body.host, "state": st, "detail": detail, **info}


# ------------------------------------------------------------------ test a DC for real
def _test(ad: AD, host: str) -> dict:
    """Everything a DC needs for correct SYSVOL permissions, tested instead of inferred. Changes nothing on the
    DC except temporary files, which are removed again."""
    from .replication import _dc_record_for
    from .. import fscheck
    from ..sysvol import SmbSysvol
    pdc_host, _, dcs = _pdc(ad)
    if host.lower() not in {d["host"].lower() for d in dcs}:
        raise HTTPException(404, f"{host} is not a DC of this domain")
    rec = _dc_record_for(host, ad.dc)
    _need_ssh(rec, "to test it")
    _need_root(rec, "Testing SYSVOL replication")
    is_pdc = host.lower() == pdc_host.lower()
    checks, fs = [], None

    def add(cid, label, state, detail=""):
        checks.append({"id": cid, "label": label, "state": state, "detail": detail})

    def tail(res, n=3):
        lines = [x.strip() for x in ((res["stdout"] or "") + "\n" + (res["stderr"] or "")).splitlines() if x.strip()]
        return " ".join(lines[-n:])[-500:]

    try:
        with Remote(rec) as r:
            # 1. the disk
            fs = fscheck.check(r)
            if fs.get("ok") is None:
                add("fs", "The disk can store Samba's ACLs", "warn", f"Couldn't test: {fs.get('error')}")
            else:
                add("fs", "The disk can store Samba's ACLs", "ok" if fs["ok"] else "fail",
                    fs["summary"] + ("" if fs["ok"] else ". " + "; ".join(fs["problems"])))
            # 2. Samba itself writes a Windows ACL to a temporary file next to SYSVOL
            sysvol = _sysvol_path(r)
            res = r.run(f"T=$(mktemp -p \"$(dirname {shlex.quote(sysvol)})\" .adac-acltest-XXXXXX) || exit 97; "
                        "samba-tool ntacl set 'O:BAG:BAD:P(A;;FA;;;BA)(A;;FR;;;AU)' \"$T\" 2>&1; rc=$?; rm -f \"$T\"; exit $rc", timeout=120)
            add("ntacl", "Samba can write a Windows ACL", "ok" if res["code"] == 0 else "fail",
                "Set one on a temporary file" if res["code"] == 0 else tail(res))
            # 3. the permissions on the real SYSVOL files
            res = r.run("samba-tool ntacl sysvolcheck 2>&1", timeout=300)
            out = tail(res)
            if res["code"] == 0:
                add("sysvolcheck", "SYSVOL files have the right permissions", "ok", "samba-tool ntacl sysvolcheck: no differences")
            else:
                able = all(c["state"] != "fail" for c in checks)
                add("sysvolcheck", "SYSVOL files have the right permissions", "warn" if able and is_pdc else "fail",
                    out + (". Fix: Group Policy > SYSVOL consistency > Reset permissions." if able else ""))
            # 4. the replication job, and the files compared with the PDC's
            if is_pdc:
                add("job", "SYSVOL replication job", "ok", "Not needed: this is the PDC emulator, which holds the master copy")
            elif r.run(f"[ -x {PULL} ] && [ -f {CONF} ]")["code"] != 0:
                add("job", "SYSVOL replication job", "warn", "Not set up on this DC")
            else:
                st, detail = _state(_read_status(rec))
                add("job", "SYSVOL replication job", {"ok": "ok", "pending": "warn", "unverified": "warn"}.get(st, "fail"), detail)
                # same transfer as the pull, but a dry run that compares file contents (checksums)
                res = r.run(f". {CONF}; S={STATE}; rsync -rlnc --delete --itemize-changes --timeout=120 "
                            '-e "ssh -i $S/id_ed25519 -p $PORT -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$S/known_hosts '
                            '-o HostKeyAlias=adac-pdc -o ConnectTimeout=15" "$SSH_USER@$SOURCE:$SRC_PATH/" "$DST_PATH/"', timeout=600)
                diff = [x for x in (res["stdout"] or "").splitlines() if x[:1] in "<>ch*" and x.strip()]
                if res["code"] != 0:
                    add("files", "Files identical to the PDC's", "fail", f"Couldn't compare: {_rc_text(res['code'], tail(res))}")
                elif diff:
                    add("files", "Files identical to the PDC's", "warn", f"{len(diff)} difference(s); the next pull should fix them: "
                        + ", ".join(x.split(" ", 1)[-1].strip() for x in diff[:5]))
                else:
                    add("files", "Files identical to the PDC's", "ok", "Compared by checksum")
    except RemoteError as e:
        add("ssh", "SSH to the DC", "fail", e.message)
    # 5. what clients do: read SYSVOL over SMB
    try:
        with SmbSysvol(ad, host=host, base="") as smb:
            n = sum(1 for x in smb.list_dir("Policies") if x["dir"] and x["name"].startswith("{"))
            for x in smb.list_dir("Policies"):
                if x["dir"] and x["name"].startswith("{"):
                    smb.list_dir(f"Policies/{x['name']}")
        add("smb", "SYSVOL opens over the network (SMB)", "ok", f"Listed {n} Group Policy folder(s) as {ad.session.actor}")
    except Exception as e:  # noqa: BLE001 - whatever it is, it's this check's result
        add("smb", "SYSVOL opens over the network (SMB)", "fail", getattr(e, "message", None) or str(e))
    states = {c["state"] for c in checks}
    return {"host": host, "is_pdc": is_pdc, "checks": checks, "fs": fs,
            "verdict": "fail" if "fail" in states else "warn" if "warn" in states else "ok"}


@router.get("/test-targets")
def test_targets(ad: AD = Depends(ad_dep)):
    return {"dcs": [{"name": d["name"], "host": d["host"], "ssh": d["ssh"]} for d in _pdc(ad)[2] if d["type"] != "windows"]}


@router.post("/test")
def test_dc(body: HostIn, ad: AD = Depends(ad_dep)):
    out = _test(ad, body.host)
    audit(ad, "sysvol_repl.test", body.host, out["verdict"] != "fail",
          {"verdict": out["verdict"], "failed": [f"{c['label']}: {c['detail']}"[:300] for c in out["checks"] if c["state"] == "fail"]})
    return out


# ------------------------------------------------------------------ console edits
def configured() -> bool:
    return bool(_settings())
