"""SYSVOL access for Group Policy files.

Two interchangeable backends, both addressing paths relative to the domain's
Policies folder (e.g. "{GUID}/Machine/Registry.pol"):

* SmbSysvol: \\\\<dc>\\SYSVOL\\<domain>\\Policies over SMB, authenticated as the
  signed-in user (or the service account for local users). This is what GPMC
  does: no SSH needed, works for Samba and Windows DCs, changes are made by the
  user's own account and files inherit the correct NT ACLs.
* SshSysvol: the DC's filesystem over SSH (root / sudo). Used when SMB is not
  reachable or when the DC is set to "ssh" in Settings.

open_sysvol(ad) picks one according to the DC's "sysvol_access" setting
(auto | smb | ssh). Errors are raised as RemoteError so the API returns a
clean message.
"""
import datetime as dt
import logging
import socket

from .remote import Remote, RemoteError

log = logging.getLogger("app.sysvol")


def _ssh_policies_root(ad) -> str:
    p = (ad.dc.get("ssh") or {}).get("sysvol_path")
    if p:
        return p.rstrip("/\\")
    if ad.dc.get("type") == "windows":
        return "C:/Windows/SYSVOL/domain/Policies"
    return f"/var/lib/samba/sysvol/{ad.info['domain'].lower()}/Policies"


def _creds(ad):
    """Credentials for SMB: the signed-in AD user, or the service account for local users."""
    s = ad.session
    if s.kind == "ad":
        sam = None
        try:
            e = ad.get(s.dn, ["sAMAccountName"]) if s.dn else None
            sam = e["attributes"].get("sAMAccountName", [None])[0] if e else None
        except Exception:
            pass
        user = f"{ad.info['netbios']}\\{sam}" if sam and ad.info.get("netbios") else (s.upn or s.username)
        return user, s.password()
    from .sessions import service_account
    sa = service_account()
    if not sa:
        raise RemoteError("Local users need a service account (Settings > Service account) to edit SYSVOL", 400)
    return sa["username"], sa["password"]


# ------------------------------------------------------------------ SMB
class SmbSysvol:
    kind = "smb"

    def __init__(self, ad, host: str | None = None, base: str = "Policies"):
        """host: another DC than the session's (for cross-DC checks); base: folder under
        SYSVOL\\<domain> (Policies, or scripts for NETLOGON)."""
        import importlib.util
        if importlib.util.find_spec("smbclient") is None:  # pragma: no cover
            raise RemoteError("SMB support is not installed in this image", 500)
        self.host = host or ad.dc["host"]
        self.root = f"\\\\{self.host}\\SYSVOL\\{ad.info['domain'].lower()}" + (f"\\{base}" if base else "")
        self.user, self.password = _creds(ad)
        self.cache = {}
        self.windows = False  # paths are case-insensitive over SMB

    # --- plumbing
    def _kw(self):
        # per-operation kwargs; they select the session registered in __enter__
        return {"username": self.user, "password": self.password, "connection_cache": self.cache}

    def _p(self, rel: str) -> str:
        rel = (rel or "").replace("/", "\\").strip("\\")
        return f"{self.root}\\{rel}" if rel else self.root

    def _err(self, e: Exception, what: str):
        from smbprotocol.exceptions import SMBAuthenticationError, SMBOSError, SMBResponseException
        msg = str(e)
        if isinstance(e, SMBAuthenticationError):
            raise RemoteError(f"SMB sign-in to {self.host} failed for {self.user}: {msg}", 403)
        if isinstance(e, (SMBOSError, FileNotFoundError, PermissionError, OSError)) and getattr(e, "errno", None) == 2:
            raise RemoteError(f"Not found in SYSVOL: {what}", 404)
        if isinstance(e, PermissionError) or "STATUS_ACCESS_DENIED" in msg:
            raise RemoteError(f"Access denied in SYSVOL ({what}) for {self.user}", 403)
        if isinstance(e, SMBResponseException) and "OBJECT_NAME_NOT_FOUND" in msg:
            raise RemoteError(f"Not found in SYSVOL: {what}", 404)
        if isinstance(e, (ConnectionError, socket.timeout, TimeoutError, ValueError)):
            raise RemoteError(f"Cannot reach SYSVOL on {self.host} over SMB (port 445): {msg}", 503)
        raise RemoteError(f"SYSVOL error ({what}): {msg}", 502)

    def __enter__(self):
        import smbclient
        try:
            smbclient.register_session(self.host, auth_protocol="ntlm", connection_timeout=15, **self._kw())
        except Exception as e:
            self._err(e, "connect")
        return self

    def __exit__(self, *a):
        import smbclient
        try:
            smbclient.reset_connection_cache(fail_on_error=False, connection_cache=self.cache)
        except Exception:
            pass

    # --- operations
    def list_dir(self, rel: str):
        import smbclient
        out = []
        try:
            for ent in smbclient.scandir(self._p(rel), **self._kw()):
                st = ent.stat()
                out.append({"name": ent.name, "dir": ent.is_dir(), "size": 0 if ent.is_dir() else st.st_size,
                            "mtime": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat()})
        except Exception as e:
            self._err(e, rel or "Policies")
        return sorted(out, key=lambda x: (not x["dir"], x["name"].lower()))

    def exists(self, rel: str) -> bool:
        import smbclient
        try:
            smbclient.stat(self._p(rel), **self._kw())
            return True
        except Exception as e:
            if "OBJECT_NAME_NOT_FOUND" in str(e) or "OBJECT_PATH_NOT_FOUND" in str(e) or getattr(e, "errno", None) == 2:
                return False
            self._err(e, rel)

    def read(self, rel: str) -> bytes:
        import smbclient
        try:
            with smbclient.open_file(self._p(rel), mode="rb", **self._kw()) as f:
                return f.read()
        except Exception as e:
            self._err(e, rel)

    def write(self, rel: str, data: bytes, mkdirs=False):
        import smbclient
        try:
            if mkdirs:
                parent = rel.replace("\\", "/").rsplit("/", 1)[0] if "/" in rel.replace("\\", "/") else ""
                if parent:
                    smbclient.makedirs(self._p(parent), exist_ok=True, **self._kw())
            # Overwrite in place (FILE_OVERWRITE_IF): the file keeps its security descriptor.
            with smbclient.open_file(self._p(rel), mode="wb", **self._kw()) as f:
                f.write(data)
        except Exception as e:
            self._err(e, rel)

    def mkdir(self, rel: str):
        import smbclient
        try:
            smbclient.makedirs(self._p(rel), exist_ok=True, **self._kw())
        except Exception as e:
            self._err(e, rel)

    def _set_info_sd(self, rel: str, sd_bytes: bytes, is_dir: bool, info: int):
        from smbclient._io import SMBDirectoryIO, SMBFileIO, SMBFileTransaction
        from smbprotocol.open import SMB2SetInfoRequest
        cls = SMBDirectoryIO if is_dir else SMBFileIO
        raw = cls(self._p(rel), mode="r", desired_access=0x000E0000, **self._kw())  # READ_CONTROL|WRITE_DAC|WRITE_OWNER
        with SMBFileTransaction(raw) as t:
            req = SMB2SetInfoRequest()
            req["info_type"] = 3          # SMB2_0_INFO_SECURITY
            req["additional_information"] = info
            req["file_id"] = raw.fd.file_id
            req["buffer"] = sd_bytes
            t += (req, lambda request: raw.fd.connection.receive(request))

    def set_sd(self, rel: str, sd_bytes: bytes, is_dir: bool) -> str:
        """Set a security descriptor over SMB (SET_INFO / SecurityInformation).

        The DACL is applied first and the owner/group second, in separate requests. On a
        Samba DC, applying all three at once with an owner/group that is also in the DACL
        (Domain Admins) maps that group to the POSIX owning group with no permissions and
        locks other Domain Admins out of the folder. In two steps it becomes a named POSIX
        ACL entry with full access, while the NT ACL ends up identical."""
        try:
            self._set_info_sd(rel, sd_bytes, is_dir, 0x4)        # DACL
        except Exception as e:
            self._err(e, rel)
        try:
            self._set_info_sd(rel, sd_bytes, is_dir, 0x1 | 0x2)  # owner + group
            return "dacl+owner"
        except Exception:
            return "dacl"  # not allowed to set the owner: the DACL alone still applies

    def rmtree(self, rel: str):
        from smbclient import shutil as smb_shutil
        if not rel.strip("/\\"):
            raise RemoteError("Refusing to delete the Policies folder", 400)
        try:
            smb_shutil.rmtree(self._p(rel), **self._kw())
        except Exception as e:
            self._err(e, rel)


# ------------------------------------------------------------------ SSH
class SshSysvol:
    kind = "ssh"

    def __init__(self, ad):
        self.ad = ad
        self.root = _ssh_policies_root(ad)
        self.r = None

    def __enter__(self):
        self.r = Remote(self.ad.dc).__enter__()
        self.windows = self.r.windows
        try:  # GPO files are root's on a Samba DC; the limited helper doesn't hand out file access
            self.r.require_root("Editing Group Policy files over SSH")
        except RemoteError:
            self.r.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *a):
        if self.r:
            self.r.__exit__(*a)

    def _p(self, rel: str) -> str:
        """SYSVOL paths are case-insensitive on Windows but not on Linux: resolve each part."""
        rel = (rel or "").replace("\\", "/").strip("/")
        if not rel:
            return self.root
        if self.r.windows:
            return f"{self.root}/{rel}"
        cur = self.root
        for part in rel.split("/"):
            try:
                names = [x["name"] for x in self.r.list_dir(cur)]
            except RemoteError:
                names = []
            cur = f"{cur}/{next((n for n in names if n.lower() == part.lower()), part)}"
        return cur

    def list_dir(self, rel: str):
        return self.r.list_dir(self._p(rel))

    def exists(self, rel: str) -> bool:
        try:
            self.r.read_file(self._p(rel))
            return True
        except RemoteError:
            return False

    def read(self, rel: str) -> bytes:
        return self.r.read_file(self._p(rel))

    def write(self, rel: str, data: bytes, mkdirs=False):
        self.r.write_file(self._p(rel), data, backup=False, mkdirs=mkdirs)
        if mkdirs and not self.r.windows:
            # files written as root bypass Samba's ACL handling: re-apply SYSVOL ACLs
            self.r.root("sysvolreset", timeout=300)

    def mkdir(self, rel: str):
        p = self._p(rel)
        if self.r.windows:
            self.r.ps_check(f"New-Item -ItemType Directory -Force -Path '{p}' | Out-Null")
        else:
            import shlex
            self.r.check(f"mkdir -p {shlex.quote(p)}")

    def rmtree(self, rel: str):
        if not rel.strip("/\\"):
            raise RemoteError("Refusing to delete the Policies folder", 400)
        p = self._p(rel)
        if self.r.windows:
            self.r.ps_check(f"Remove-Item -Recurse -Force -LiteralPath '{p}'")
        else:
            import shlex
            self.r.check(f"rm -rf -- {shlex.quote(p)}")


# ------------------------------------------------------------------ selection
def smb_reachable(host: str, timeout=4) -> bool:
    try:
        socket.create_connection((host, 445), timeout).close()
        return True
    except OSError:
        return False


def mode_for(dc: dict) -> str:
    m = (dc.get("sysvol_access") or "auto").lower()
    return m if m in ("auto", "smb", "ssh") else "auto"


def open_sysvol(ad):
    """Return an (un-entered) SYSVOL backend for the session's DC."""
    mode = mode_for(ad.dc)
    ssh_ok = bool((ad.dc.get("ssh") or {}).get("enabled"))
    if mode == "ssh":
        if not ssh_ok:
            raise RemoteError("This DC is set to edit SYSVOL over SSH, but SSH is not configured "
                              "(Settings > Domain controllers)", 503)
        return SshSysvol(ad)
    if mode == "smb" or smb_reachable(ad.dc["host"]):
        return SmbSysvol(ad)
    if ssh_ok:
        return SshSysvol(ad)
    raise RemoteError(f"Cannot reach SYSVOL on {ad.dc['host']}: SMB (port 445) is not reachable and SSH is not "
                      "configured for this DC", 503)
