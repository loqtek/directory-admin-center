"""Step-by-step SSH diagnosis for a DC configuration (saved or not yet saved).

Each step says what was checked, what happened and - when it fails - what to do about it.
Nothing is changed: the host key is shown but not pinned (that happens on first real use)."""
import base64
import hashlib
import io
import socket
import time

import paramiko

from . import dcstore


def _fp(key) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def _load_pkey(text: str, passphrase: str):
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text), password=passphrase or None)
        except (paramiko.SSHException, ValueError):
            continue
    return None


def _exec(t: paramiko.Transport, cmd: str, timeout=20):
    ch = t.open_session(timeout=10)
    ch.settimeout(timeout)
    ch.exec_command(cmd)
    out, err = b"", b""
    end = time.time() + timeout
    while time.time() < end:
        if ch.recv_ready():
            out += ch.recv(65536)
        if ch.recv_stderr_ready():
            err += ch.recv_stderr(65536)
        if ch.exit_status_ready() and not ch.recv_ready() and not ch.recv_stderr_ready():
            break
        time.sleep(0.05)
    code = ch.recv_exit_status() if ch.exit_status_ready() else -1
    ch.close()
    return code, out.decode(errors="replace").strip(), err.decode(errors="replace").strip()


def _source_ip(ip: str, port: int) -> str:
    try:
        s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((ip, port))
        src = s.getsockname()[0]
        s.close()
        return src
    except OSError:
        return "?"


def diagnose(dc: dict) -> dict:
    ssh = dc.get("ssh") or {}
    host = ssh.get("host") or dc.get("host")
    port = int(ssh.get("port") or 22)
    user = ssh.get("username") or "root"
    windows = dc.get("type") == "windows"
    steps = []
    result = {"ok": False, "steps": steps, "fingerprint": None, "host": host, "port": port}

    def add(name, ok, detail, hint=None, warn=False):
        steps.append({"name": name, "ok": ok, "warning": warn, "detail": detail, "hint": hint})
        return ok

    if not host:
        add("Host", False, "No host name configured")
        return result
    # 1. DNS
    try:
        ips = sorted({i[4][0] for i in socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)})
        add("Resolve host name", True, f"{host} → {', '.join(ips)}")
    except socket.gaierror as e:
        add("Resolve host name", False, f"{host} could not be resolved ({e.strerror})",
            "Check the spelling, or enter the IP address. The console resolves names through the Docker host's DNS.")
        return result
    # 2. TCP
    src = _source_ip(ips[0], port)
    t0 = time.time()
    try:
        sock = socket.create_connection((host, port), 8)
        add("Connect to SSH port", True, f"TCP {port} is open ({int((time.time() - t0) * 1000)} ms)")
    except socket.timeout:
        add("Connect to SSH port", False, f"No answer on TCP {port} after 8 s",
            f"A firewall is silently dropping the connection: on the DC (ufw, nftables/iptables, Windows Defender "
            f"Firewall) or on the network in between. Allow TCP {port} from this console's address (seen by the DC "
            f"as the Docker host's IP; this container is {src}). Check with: ss -tlnp | grep ':{port}' on the DC.")
        return result
    except ConnectionRefusedError:
        add("Connect to SSH port", False, f"TCP {port} refused the connection",
            f"The DC is reachable but nothing listens on port {port}. Is sshd installed and running "
            f"(systemctl status ssh / Get-Service sshd), and is {port} the right port?")
        return result
    except OSError as e:
        add("Connect to SSH port", False, f"{e.strerror or e}",
            "No route to the DC from this console: check routing/VLANs between the Docker host and the DC.")
        return result
    # 3. banner + handshake + host key
    try:
        t = paramiko.Transport(sock)
        t.banner_timeout = 10
        t.start_client(timeout=12)
        banner = (t.remote_version or "").strip()
        add("SSH handshake", True, banner or "OK")
    except Exception as e:
        add("SSH handshake", False, f"{e}", "Something answered on that port but did not complete an SSH handshake. "
            "Check that the port really is the SSH server's.")
        sock.close()
        return result
    try:
        key = t.get_remote_server_key()
        line = key.get_name() + " " + key.get_base64()
        result["fingerprint"] = _fp(key)
        pinned = ssh.get("host_key") or ""
        if pinned and pinned != line:
            add("Host key", False, f"{key.get_name()} {result['fingerprint']} does not match the pinned key",
                "The DC's SSH key changed (rebuilt or reinstalled DC?) or something is intercepting the connection. "
                "If the change is expected, use 'Reset pinned host key'.")
            t.close()
            return result
        add("Host key", True, f"{key.get_name()} {result['fingerprint']}" + (" (matches the pinned key)" if pinned
                                                                             else " (will be pinned on first use)"))
        # 4. authentication
        try:
            if ssh.get("auth") == "key":
                pkey = _load_pkey(dcstore.ssh_secret(dc, "private_key"), dcstore.ssh_secret(dc, "passphrase"))
                if not pkey:
                    add("Sign in", False, "The private key could not be read", "Paste an OpenSSH/PEM ed25519, ECDSA or RSA "
                        "key, and its passphrase if it has one.")
                    return result
                t.auth_publickey(user, pkey)
            else:
                pw = dcstore.ssh_secret(dc, "password")
                if not pw:
                    add("Sign in", False, "No password entered", "Enter the SSH password (or switch to key authentication).")
                    return result
                t.auth_password(user, pw)
            add("Sign in", True, f"Signed in as {user}")
        except paramiko.BadAuthenticationType as e:
            add("Sign in", False, f"The server doesn't accept this method; it allows: {', '.join(e.allowed_types)}",
                "Switch the authentication method, or enable it in sshd_config (PasswordAuthentication / PubkeyAuthentication).")
            return result
        except paramiko.AuthenticationException:
            add("Sign in", False, f"Authentication failed for {user}",
                "Wrong user name, password or key. For root also check 'PermitRootLogin' in sshd_config "
                "(prohibit-password blocks passwords for root).")
            return result
        # 5. commands
        if windows:
            code, out, err = _exec(t, 'powershell -NoProfile -Command "whoami; hostname; $PSVersionTable.PSVersion.ToString()"')
            if not add("Run a command", code == 0, (out or err)[:300], None if code == 0 else
                       "The shell didn't run PowerShell. Install OpenSSH Server with PowerShell available."):
                return result
            code, out, err = _exec(t, 'powershell -NoProfile -Command "foreach($m in \'GroupPolicy\',\'DnsServer\',\'ActiveDirectory\')'
                                      '{ if(Get-Module -ListAvailable $m){\\"$m ok\\"} else {\\"$m MISSING\\"} }; '
                                      'if(Get-Command repadmin -ErrorAction SilentlyContinue){\'repadmin ok\'}else{\'repadmin MISSING\'}"')
            missing = [l.split()[0] for l in out.splitlines() if "MISSING" in l]
            add("Management tools", not missing, out.replace("\r", "")[:300],
                None if not missing else f"Install RSAT for: {', '.join(missing)} (Install-WindowsFeature RSAT-AD-Tools, "
                                         "GPMC, RSAT-DNS-Server).", warn=bool(missing))
            # which delegated groups the account is in, and so which features will work
            code, out, _ = _exec(t, 'powershell -NoProfile -Command "whoami /groups /fo csv | ConvertFrom-Csv | ForEach-Object { $_.\'Group Name\' }"')
            groups = {g.strip().split("\\")[-1].lower() for g in out.splitlines() if g.strip()}
            if code == 0 and groups:
                admin = bool(groups & {"domain admins", "enterprise admins", "administrators"})
                if admin:
                    add("Permissions", True, "An administrator: every feature works. For least privilege, use a delegated account "
                        "instead (see What this SSH account needs).")
                else:
                    have = [(label, g in groups) for g, label in (("dnsadmins", "DNS"), ("group policy creator owners", "creating GPOs"),
                                                                   ("event log readers", "event logs"), ("server operators", "services"))]
                    add("Permissions", True, "Delegated account. Works: replication status, console"
                        + "".join(f", {label}" for label, ok in have if ok)
                        + ". Doesn't: Replicate now / KCC (Domain Admins)" + "".join(f", {label}" for label, ok in have if not ok) + ".",
                        warn=not all(ok for _, ok in have))
        else:
            code, out, err = _exec(t, "id -un; hostname -f 2>/dev/null || hostname; uname -sr")
            if not add("Run a command", code == 0, (out or err).replace("\n", " · ")[:300], None if code == 0 else
                       "The account can sign in but not run commands (restricted shell?)."):
                return result
            whoami = out.splitlines()[0] if out else ""
            prefix = ""
            from .privhelper import HELPER_PATH, HELPER_VERSION
            from .remote import privilege_of
            if whoami == "root":
                add("Privileges", True, "Signed in as root: every feature works.")
            elif privilege_of(ssh) == "helper":
                code, hv, err = _exec(t, f"sudo -n {HELPER_PATH} version")
                hv = hv.strip()
                ok = code == 0 and hv.isdigit()
                if not add("Limited helper", ok and int(hv) >= HELPER_VERSION,
                           (f"Version {hv}. Day-to-day work runs through it: smb.conf and other config files, services, DC logs, "
                            "the sign-in log, LDAPS certificates, SYSVOL permission resets and replication runs. "
                            "Adding or removing DCs, setting up SYSVOL replication and DC backups need root.") if ok else (err or hv)[:200],
                           None if ok and int(hv) >= HELPER_VERSION else
                           ("The helper on the DC is older than this console needs: run the setup script again as root." if ok else
                            f"Run the least-privilege setup script on the DC as root, so {user} may run {HELPER_PATH} with sudo "
                            "(Settings > Domain controllers > Least-privilege setup).")):
                    return result
                code, _, _ = _exec(t, "sudo -n true")
                if code == 0:
                    add("Only the helper", True, f"{user} also has full sudo, so the helper doesn't limit anything. "
                        "Remove its other sudo rules to get least privilege.", warn=True)
                else:
                    add("Only the helper", True, f"{user} can't use sudo for anything else. Good.")
            elif whoami != "root":
                if ssh.get("sudo"):
                    code, _, err = _exec(t, "sudo -n true")
                    if not add("sudo without password", code == 0, "OK" if code == 0 else err[:200],
                               None if code == 0 else f"Give {user} passwordless sudo for samba-tool, testparm, smbcontrol, "
                               "systemctl and file access (e.g. a NOPASSWD rule in /etc/sudoers.d/)."):
                        return result
                    prefix = "sudo -n "
                else:
                    add("Privileges", True, f"Signed in as {whoami} (not root) without sudo: reading files works, but "
                        "changes to smb.conf, services and SYSVOL ACLs need root. Enable 'Use sudo' if allowed.", warn=True)
            code, out, _ = _exec(t, prefix + "sh -c 'for c in samba-tool testparm smbcontrol; do command -v $c >/dev/null "
                                             "&& echo \"$c ok\" || echo \"$c MISSING\"; done; samba --version 2>/dev/null'")
            missing = [l.split()[0] for l in out.splitlines() if "MISSING" in l]
            add("Samba tools", not missing, out.replace("\n", " · ")[:300],
                None if not missing else "This doesn't look like a Samba AD DC (or the tools aren't in PATH). "
                                         "Is the platform set correctly?", warn=bool(missing))
        result["ok"] = all(s["ok"] for s in steps)
        return result
    finally:
        try:
            t.close()
        except Exception:
            pass


def with_stored_secrets(form: dict) -> dict:
    """Use stored secrets for fields left empty in the form (editing a saved DC)."""
    dc = dcstore._defaults(dict(form))
    existing = dcstore.get_dc(form["id"]) if form.get("id") else None
    if existing:
        for f in ("password", "private_key", "passphrase"):
            if not dc["ssh"].get(f):
                dc["ssh"][f] = existing["ssh"].get(f, "")
        if not dc["ssh"].get("host_key"):
            dc["ssh"]["host_key"] = existing["ssh"].get("host_key", "")
    dc["ssh"]["enabled"] = True
    return dc
