"""SSH access to domain controllers (Samba on Linux, or Windows with OpenSSH).

All file I/O goes through exec channels (cat/base64 or PowerShell) so it also works
when the SSH user needs ``sudo``. Host keys are pinned on first use (TOFU).
"""
import base64
import codecs
import hashlib
import io
import shlex
import socket
import time

import paramiko

from . import dcstore


class RemoteError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


class _PinPolicy(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected: str):
        self.expected = expected
        self.seen = None

    def missing_host_key(self, client, hostname, key):
        fp = key.get_name() + " " + key.get_base64()
        self.seen = fp
        if self.expected and self.expected != fp:
            raise RemoteError(
                f"SSH host key for {hostname} changed! Expected {fingerprint(self.expected)}, got "
                f"{fingerprint(fp)}. Reset the pinned key in Settings > Domain controllers if this is expected.", 409)


def fingerprint(key_line: str) -> str:
    try:
        blob = base64.b64decode(key_line.split(" ", 1)[1])
        return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    except Exception:
        return "?"


def _load_pkey(text: str, passphrase: str):
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text), password=passphrase or None)
        except (paramiko.SSHException, ValueError):
            continue
    raise RemoteError("Could not parse SSH private key (supported: ed25519, ecdsa, rsa)")


class Remote:
    def __init__(self, dc: dict):
        self.dc = dc
        self.ssh_cfg = dc["ssh"]
        if not self.ssh_cfg.get("enabled"):
            raise RemoteError(f"SSH is not enabled for {dc['name']}. Configure it in Settings > Domain controllers.", 409)
        self.windows = dc.get("type") == "windows"
        self.client = paramiko.SSHClient()
        policy = _PinPolicy(self.ssh_cfg.get("host_key", ""))
        self.client.set_missing_host_key_policy(policy)
        kw = dict(hostname=self.ssh_cfg.get("host") or dc["host"], port=int(self.ssh_cfg.get("port") or 22),
                  username=self.ssh_cfg.get("username"), timeout=10, banner_timeout=10, auth_timeout=15,
                  allow_agent=False, look_for_keys=False)
        if self.ssh_cfg.get("auth") == "key":
            kw["pkey"] = _load_pkey(dcstore.ssh_secret(dc, "private_key"), dcstore.ssh_secret(dc, "passphrase"))
        else:
            kw["password"] = dcstore.ssh_secret(dc, "password")
        try:
            self.client.connect(**kw)
        except RemoteError:
            raise
        except paramiko.AuthenticationException:
            raise RemoteError(f"SSH authentication failed for {kw['username']}@{kw['hostname']}", 401)
        except (socket.error, paramiko.SSHException) as e:
            raise RemoteError(f"SSH connection to {kw['hostname']} failed: {e}", 503)
        if policy.seen and not self.ssh_cfg.get("host_key"):
            dcstore.set_host_key(dc["id"], policy.seen)
        # verify against pinned key even when paramiko did not call the policy
        server_key = self.client.get_transport().get_remote_server_key()
        line = server_key.get_name() + " " + server_key.get_base64()
        pinned = self.ssh_cfg.get("host_key") or policy.seen
        if pinned and pinned != line:
            self.close()
            raise RemoteError(f"SSH host key mismatch for {kw['hostname']} ({fingerprint(line)})", 409)

    # ---------------------------------------------------------------- privileges
    @property
    def privilege(self) -> str:
        """How this account gets root: 'root' (signs in as root), 'sudo' (full passwordless sudo) or 'helper'
        (only the limited adac-helper may run as root)."""
        return privilege_of(self.ssh_cfg)

    def require_root(self, what: str):
        """Refuse a root-only job on an account that only has the limited helper."""
        if not self.windows and self.privilege == "helper":
            raise RemoteError(f"{what} needs full root on {self.dc['name']}. Its SSH account ({self.ssh_cfg.get('username')}) "
                              "only has the limited helper. Use root or an account with full sudo for this job "
                              "(Settings > Domain controllers), then switch back.", 403)

    def _helper_argv(self, action: str, *args: str) -> str:
        from .privhelper import HELPER_PATH, HELPER_SCRIPT
        argv = " ".join(shlex.quote(str(a)) for a in (action, *args))
        if self.privilege == "helper":
            if not getattr(self, "_helper_ok", False):
                self._check_helper()
            return f"sudo -n {HELPER_PATH} {argv}"
        cmd = f"sh -c {shlex.quote(HELPER_SCRIPT)} adac-helper {argv}"
        return "sudo -n sh -c " + shlex.quote(cmd) if self.privilege == "sudo" else cmd

    def _check_helper(self):
        from .privhelper import HELPER_PATH, HELPER_VERSION
        r = self.run(f"sudo -n {HELPER_PATH} version", sudo=False, timeout=30)
        v = (r["stdout"] or "").strip()
        if r["code"] != 0 or not v.isdigit():
            raise RemoteError(f"The limited helper isn't set up on {self.dc['name']}, or {self.ssh_cfg.get('username')} may not run it with sudo. "
                              "Run the setup script from Settings > Domain controllers > Least-privilege setup on the DC as root. "
                              f"({(r['stderr'] or r['stdout']).strip()[:200]})", 409)
        if int(v) < HELPER_VERSION:
            raise RemoteError(f"The helper on {self.dc['name']} is version {v}; this console needs version {HELPER_VERSION}. "
                              "Run the setup script from Settings > Domain controllers again on the DC as root.", 409)
        self._helper_ok = True

    def root(self, action: str, *args: str, stdin: bytes | str | None = None, timeout: int = 300, on_output=None):
        """Run one privileged step (see privhelper.py) the way this account allows."""
        return self.run(self._helper_argv(action, *args), stdin, timeout, sudo=False, on_output=on_output)

    def root_check(self, action: str, *args: str, stdin=None, timeout: int = 300):
        r = self.root(action, *args, stdin=stdin, timeout=timeout)
        if r["code"] != 0:
            raise RemoteError((r["stderr"] or r["stdout"]).strip()[-2000:] or f"exit code {r['code']}")
        return r

    def tail_command(self, source: str) -> str:
        """The command that follows one of the DC logs (for a pty session that ends when we hang up)."""
        return self._helper_argv("tail", source)

    # ---------------------------------------------------------------- exec
    def run(self, command: str, stdin: bytes | str | None = None, timeout: int = 120, sudo: bool | None = None,
            on_output=None):
        """Run a command. on_output(text) is called with stdout/stderr as it arrives (for live logs).
        With full sudo every command runs as root; with the limited helper, plain commands run as the user."""
        if isinstance(stdin, str):
            stdin = stdin.encode()
        if not self.windows and (self.privilege == "sudo" if sudo is None else sudo):
            command = "sudo -n sh -c " + shlex.quote(command)
        t0 = time.time()
        chan = self.client.get_transport().open_session(timeout=10)
        chan.settimeout(timeout)
        chan.exec_command(command)
        if stdin:
            chan.sendall(stdin)
        chan.shutdown_write()
        out, err = b"", b""
        dec_out = codecs.getincrementaldecoder("utf-8")("replace")
        dec_err = codecs.getincrementaldecoder("utf-8")("replace")

        def feed(chunk, dec):
            if on_output and chunk:
                try:
                    on_output(dec.decode(chunk))
                except Exception:  # noqa: BLE001 - a log callback must never break the command
                    pass
            return chunk
        try:
            while True:
                if chan.recv_ready():
                    out += feed(chan.recv(65536), dec_out)
                elif chan.recv_stderr_ready():
                    err += feed(chan.recv_stderr(65536), dec_err)
                elif chan.exit_status_ready():
                    while chan.recv_ready():
                        out += feed(chan.recv(65536), dec_out)
                    while chan.recv_stderr_ready():
                        err += feed(chan.recv_stderr(65536), dec_err)
                    break
                else:
                    if time.time() - t0 > timeout:
                        raise RemoteError(f"Command timed out after {timeout}s", 504)
                    time.sleep(0.02)
        except socket.timeout:
            raise RemoteError(f"Command timed out after {timeout}s", 504)
        code = chan.recv_exit_status()
        chan.close()
        return {"code": code, "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace"),
                "ms": int((time.time() - t0) * 1000)}

    def check(self, command, stdin=None, timeout=120):
        r = self.run(command, stdin, timeout)
        if r["code"] != 0:
            raise RemoteError((r["stderr"] or r["stdout"]).strip()[-2000:] or f"exit code {r['code']}")
        return r

    def powershell(self, script: str, stdin=None, timeout=180):
        """Run a PowerShell script on a Windows DC. Script goes in -EncodedCommand,
        so stdin stays free for data."""
        prefix = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" \
                 "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        enc = base64.b64encode((prefix + script).encode("utf-16-le")).decode()
        return self.run(f"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {enc}",
                        stdin, timeout, sudo=False)

    def ps_check(self, script, stdin=None, timeout=180):
        r = self.powershell(script, stdin, timeout)
        if r["code"] != 0:
            raise RemoteError((r["stderr"] or r["stdout"]).strip()[-2000:] or f"exit code {r['code']}")
        return r

    # ---------------------------------------------------------------- files
    def read_file(self, path: str) -> bytes:
        if self.windows:
            r = self.ps_check(f"[Convert]::ToBase64String([IO.File]::ReadAllBytes({_ps_quote(path)}))")
            return base64.b64decode(r["stdout"].strip() or "")
        r = self.check(f"base64 -w0 {shlex.quote(path)}")
        return base64.b64decode(r["stdout"].strip() or "")

    def write_file(self, path: str, data: bytes, backup: bool = True, mkdirs: bool = False):
        """Write in place (truncate + write) to preserve the inode and its xattrs/ACLs."""
        payload = base64.b64encode(data)
        if self.windows:
            script = (f"$p={_ps_quote(path)};"
                      + ("New-Item -ItemType Directory -Force -Path ([IO.Path]::GetDirectoryName($p)) | Out-Null;" if mkdirs else "")
                      + ("if(Test-Path $p){Copy-Item $p ($p+'.bak.'+(Get-Date -Format yyyyMMddHHmmss))};" if backup else "")
                      + "$b=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim());[IO.File]::WriteAllBytes($p,$b)")
            self.ps_check(script, payload)
            return
        q = shlex.quote(path)
        cmd = ""
        if mkdirs:
            cmd += f"mkdir -p \"$(dirname {q})\" && "
        if backup:
            cmd += f"if [ -f {q} ]; then cp -p {q} {q}.bak.$(date +%Y%m%d%H%M%S); fi && "
        cmd += f"base64 -d > /tmp/.dac_upload.$$ && cat /tmp/.dac_upload.$$ > {q}; rc=$?; rm -f /tmp/.dac_upload.$$; exit $rc"
        self.check(cmd, payload)

    def write_config(self, path: str, data: bytes):
        """Replace a DC config file (smb.conf, krb5.conf, hosts, resolv.conf), keeping a timestamped backup.
        A limited-helper account may only write those files, and no new smb.conf settings that hand out root."""
        if not self.windows and self.privilege == "helper":
            self.root_check("write-config", path, stdin=data)
        else:
            self.write_file(path, data, backup=True)

    def restore_config(self, path: str, backup: str):
        if not self.windows and self.privilege == "helper":
            self.root_check("restore-config", path, backup)
        else:
            self.write_file(path, self.read_file(backup), backup=True)

    def list_dir(self, path: str):
        if self.windows:
            r = self.ps_check(f"Get-ChildItem -Force -LiteralPath {_ps_quote(path)} | ForEach-Object "
                              "{ '{0}|{1}|{2}|{3}' -f $_.Name,[int]$_.PSIsContainer,$_.Length,$_.LastWriteTimeUtc.ToString('o') }")
            out = []
            for line in r["stdout"].splitlines():
                parts = line.strip().split("|")
                if len(parts) == 4:
                    out.append({"name": parts[0], "dir": parts[1] == "1", "size": int(parts[2] or 0), "mtime": parts[3]})
            return out
        r = self.check(f"cd {shlex.quote(path)} && find . -mindepth 1 -maxdepth 1 -printf '%f|%y|%s|%TY-%Tm-%TdT%TH:%TM:%TS\\n'")
        out = []
        for line in r["stdout"].splitlines():
            parts = line.split("|")
            if len(parts) == 4:
                out.append({"name": parts[0], "dir": parts[1] == "d", "size": int(parts[2] or 0), "mtime": parts[3]})
        return sorted(out, key=lambda x: (not x["dir"], x["name"].lower()))

    def close(self):
        try:
            self.client.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def privilege_of(ssh_cfg: dict) -> str:
    """'root', 'sudo' or 'helper' for an SSH config. Older configs only have the 'Use sudo' checkbox."""
    p = ssh_cfg.get("privilege")
    if p in ("root", "sudo", "helper"):
        return p
    return "sudo" if ssh_cfg.get("sudo") else "root"


def _ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def samba_tool_cmd(args: str, username: str, password: str):
    """Build a samba-tool command that authenticates as the signed-in user.
    The password travels on stdin (never on a command line)."""
    cmd = ("IFS= read -r PASSWD; export PASSWD; "
           f"samba-tool {args} -U {shlex.quote(username)}")
    return cmd, (password + "\n").encode()
