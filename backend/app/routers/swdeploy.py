"""Macro: deploy software with a GPO.

Creates a GPO whose computer startup script (runs as SYSTEM) checks whether a program is installed and,
if not, fetches its installer (.msi or .exe) and installs it silently. Works on Samba and Windows DCs:
it only uses the Scripts client-side extension (scripts.ini + a PowerShell file in SYSVOL), no software
installation CSE or GPMC needed.

Installer sources:
  upload - the file is copied into the GPO's own SYSVOL folder, so it replicates with the GPO and every
           computer that applies the GPO can read it (\\\\<domain>\\SysVol\\...);
  url    - each computer downloads it (optionally checked against a SHA-256);
  unc    - copied from a file share the computer accounts can read.
"""
import datetime as dt
import hashlib
import os
import re
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .. import adutil, config, db, permissions, sd as sdmod
from ..ldapconn import AD, LdapError
from ..remote import RemoteError
from ..sessions import ad_dep, audit, get as get_session

router = APIRouter(prefix="/api/macros/software", tags=["macros-software"])

APPLY_GP = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"
UPLOAD_DIR = os.path.join(getattr(config, "DATA_DIR", "/data"), "uploads")
MAX_UPLOAD = 1024 * 1024 * 1024  # 1 GiB

PRESETS = [
    {"id": "msi", "label": "MSI package", "type": "msi", "args": ""},
    {"id": "nsis", "label": "EXE: NSIS (/S)", "type": "exe", "args": "/S"},
    {"id": "inno", "label": "EXE: Inno Setup (/VERYSILENT)", "type": "exe", "args": "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-"},
    {"id": "installshield", "label": "EXE: InstallShield (/s /v\"/qn\")", "type": "exe", "args": "/s /v\"/qn /norestart\""},
    {"id": "wix", "label": "EXE: WiX bundle (/quiet)", "type": "exe", "args": "/quiet /norestart"},
    {"id": "chromium", "label": "EXE: Chrome/Brave/Edge standalone (--silent --install --system-level)",
     "type": "exe", "args": "--silent --install --system-level"},
    {"id": "custom", "label": "EXE: custom arguments", "type": "exe", "args": ""},
]


# ------------------------------------------------------------------ upload (raw body, streamed to disk)
def _uploads():
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    # forget uploads older than a day
    for f in os.listdir(UPLOAD_DIR):
        p = os.path.join(UPLOAD_DIR, f)
        if time.time() - os.path.getmtime(p) > 86400:
            try:
                os.remove(p)
            except OSError:
                pass
    return UPLOAD_DIR


@router.post("/upload")
async def upload(request: Request, filename: str):
    s = get_session(request)
    permissions.require(s, "gpo.create")
    name = os.path.basename(filename.replace("\\", "/")).strip()
    if not re.search(r"\.(msi|exe|msp|msix|zip)$", name, re.I) or not re.match(r"^[\w .()+\-\[\]{}@,~]+$", name):
        raise HTTPException(400, "Upload an .msi or .exe file (letters, digits, spaces and . ( ) - _ in the name)")
    token = secrets.token_urlsafe(12)
    path = os.path.join(_uploads(), token)
    h, size = hashlib.sha256(), 0
    with open(path, "wb") as f:
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_UPLOAD:
                f.close()
                os.remove(path)
                raise HTTPException(413, "The installer is larger than 1 GiB")
            h.update(chunk)
            f.write(chunk)
    with open(path + ".name", "w", encoding="utf-8") as f:
        f.write(name)
    return {"token": token, "filename": name, "size": size, "sha256": h.hexdigest().upper()}


def _upload_file(token: str):
    if not re.match(r"^[\w-]+$", token or ""):
        raise HTTPException(400, "Bad upload token")
    p = os.path.join(UPLOAD_DIR, token)
    if not os.path.exists(p):
        raise HTTPException(404, "The upload expired; upload the installer again")
    with open(p + ".name", encoding="utf-8") as f:
        return p, f.read().strip()


# ------------------------------------------------------------------ the script
class Detect(BaseModel):
    mode: str = "registry"   # registry (Programs and Features name) | file | msi (product code)
    value: str = ""          # name pattern (wildcards *), file path, or {product code}
    min_version: str = ""    # registry mode: also require DisplayVersion >= this


class Source(BaseModel):
    mode: str = "upload"     # upload | url | unc
    token: str = ""          # upload token
    url: str = ""
    unc: str = ""
    sha256: str = ""         # optional for url/unc


class DeployIn(BaseModel):
    software: str            # display name, e.g. "Brave Browser"
    gpo_name: str = ""       # default "Software - <software>"
    installer_type: str = "msi"  # msi | exe
    args: str = ""           # silent arguments (exe), extra properties (msi)
    detect: Detect
    source: Source
    link_to: list[str] = []
    filter_group: str = ""   # DN of a group: apply the GPO only to its members (security filtering)
    wait_for_network: bool = True
    dry_run: bool = False


def _psq(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:40] or "software"


def build_script(b: DeployIn, installer_path: str, filename: str) -> str:
    slug = _slug(b.software)
    d = b.detect
    if d.mode == "file":
        test = f"    return (Test-Path -LiteralPath {_psq(d.value)})"
    elif d.mode == "msi":
        code = "{" + d.value.strip().strip("{}").upper() + "}"
        test = ("    foreach ($k in 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall',"
                "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall') {\n"
                f"        if (Test-Path (Join-Path $k {_psq(code)})) {{ return $true }}\n    }}\n    return $false")
    else:
        test = ("    $keys = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
                "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'\n"
                f"    $hits = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -like {_psq(d.value)} }})\n"
                "    if (-not $hits) { return $false }\n")
        if d.min_version.strip():
            test += ("    $best = $hits | ForEach-Object { try { [version]($_.DisplayVersion -replace '[^0-9.].*$','') } catch { $null } } |"
                     " Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1\n"
                     f"    return ($best -and $best -ge [version]{_psq(d.min_version.strip())})")
        else:
            test += "    return $true"
    src = b.source
    if src.mode == "url":
        fetch = ("    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13\n"
                 f"    Write-Log ('Downloading ' + {_psq(src.url)})\n"
                 f"    Invoke-WebRequest -Uri {_psq(src.url)} -OutFile $Installer -UseBasicParsing")
    else:
        fetch = (f"    Write-Log ('Copying ' + {_psq(installer_path)})\n"
                 f"    Copy-Item -LiteralPath {_psq(installer_path)} -Destination $Installer -Force")
    if src.sha256.strip():
        fetch += ("\n    $hash = (Get-FileHash -LiteralPath $Installer -Algorithm SHA256).Hash\n"
                  f"    if ($hash -ne {_psq(src.sha256.strip().upper())}) {{ throw \"Checksum mismatch: got $hash\" }}")
    if b.installer_type == "msi":
        run = ("    $msiLog = Join-Path $LogDir ($Slug + '-msi.log')\n"
               "    $argList = '/i \"' + $Installer + '\" /qn /norestart /l*v \"' + $msiLog + '\"'"
               + (f" + ' ' + {_psq(b.args.strip())}" if b.args.strip() else "") + "\n"
               "    $p = Start-Process -FilePath msiexec.exe -ArgumentList $argList -Wait -PassThru")
    else:
        run = ("    $p = Start-Process -FilePath $Installer" +(f" -ArgumentList {_psq(b.args.strip())}" if b.args.strip() else "")
               + " -Wait -PassThru")
    return f"""# Generated by Directory Admin Center on {dt.date.today().isoformat()}.
# Installs {b.software} if it's missing. Runs at computer startup as SYSTEM (GPO startup script).
# Log: %ProgramData%\\ADAC\\Software\\{slug}.log and the Application event log (source ADAC).
$ErrorActionPreference = 'Stop'
$Name = {_psq(b.software)}
$Slug = {_psq(slug)}
$LogDir = Join-Path $env:ProgramData 'ADAC\\Software'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$Log = Join-Path $LogDir ($Slug + '.log')
function Write-Log([string]$m) {{ ((Get-Date -Format s) + ' ' + $m) | Out-File -FilePath $Log -Append -Encoding utf8 }}
function Write-Event([int]$id, [string]$type, [string]$m) {{
    try {{
        if (-not [Diagnostics.EventLog]::SourceExists('ADAC')) {{ New-EventLog -LogName Application -Source 'ADAC' }}
        Write-EventLog -LogName Application -Source 'ADAC' -EventId $id -EntryType $type -Message $m
    }} catch {{ }}
}}
function Test-Installed {{
{test}
}}

$Work = Join-Path $env:TEMP ('adac-' + [guid]::NewGuid().ToString('N'))
try {{
    if (Test-Installed) {{ Write-Log ($Name + ' is already installed'); exit 0 }}
    Write-Log ($Name + ' is missing: installing')
    New-Item -ItemType Directory -Path $Work | Out-Null
    $Installer = Join-Path $Work {_psq(filename)}
{fetch}
{run}
    Write-Log ('Installer exit code ' + $p.ExitCode)
    if (@(0, 3010, 1641) -notcontains $p.ExitCode) {{ throw ('The installer failed with exit code ' + $p.ExitCode) }}
    if (Test-Installed) {{
        Write-Log ($Name + ' installed')
        Write-Event 1001 Information ($Name + ' was installed by Group Policy (exit code ' + $p.ExitCode + ').')
    }} else {{
        Write-Log ('The installer finished, but ' + $Name + ' is still not detected: check the detection rule')
        Write-Event 1003 Warning ($Name + ': the installer finished but the program is not detected. Check the detection rule.')
    }}
}} catch {{
    Write-Log ('ERROR: ' + $_)
    Write-Event 1002 Error ($Name + ' could not be installed: ' + $_)
    exit 1
}} finally {{
    Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}}
"""


def _validate(b: DeployIn):
    errs = []
    if not b.software.strip():
        errs.append("Name the software")
    if b.installer_type not in ("msi", "exe"):
        errs.append("Installer type must be msi or exe")
    d = b.detect
    if d.mode not in ("registry", "file", "msi") or not d.value.strip():
        errs.append("Say how to tell it's installed (name in Programs and Features, a file, or an MSI product code)")
    if d.mode == "msi" and not re.match(r"^\{?[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?$", d.value.strip()):
        errs.append("The MSI product code looks like {12345678-1234-1234-1234-123456789012}")
    if d.min_version.strip() and not re.match(r"^\d+(\.\d+){0,3}$", d.min_version.strip()):
        errs.append("Minimum version must look like 1.2.3")
    s = b.source
    if s.mode == "url" and not re.match(r"^https?://", s.url.strip(), re.I):
        errs.append("The download URL must start with https:// (or http://)")
    if s.mode == "url" and s.url.lower().startswith("http://") and not s.sha256.strip():
        errs.append("A plain http:// download needs a SHA-256 checksum (or use https://)")
    if s.mode == "unc" and not s.unc.strip().startswith("\\\\"):
        errs.append("The share path must look like \\\\server\\share\\setup.msi")
    if s.mode == "upload" and not s.token:
        errs.append("Upload the installer")
    if s.sha256.strip() and not re.match(r"^[0-9A-Fa-f]{64}$", s.sha256.strip()):
        errs.append("SHA-256 must be 64 hex characters")
    return errs


def _filename(b: DeployIn) -> str:
    if b.source.mode == "upload":
        return _upload_file(b.source.token)[1]
    src = b.source.url if b.source.mode == "url" else b.source.unc
    name = re.split(r"[\\/]", src.split("?")[0].rstrip("/\\"))[-1]
    if not re.search(r"\.(msi|exe)$", name, re.I):
        name = _slug(b.software) + (".msi" if b.installer_type == "msi" else ".exe")
    return name


@router.get("/presets")
def presets(request: Request):
    get_session(request)
    return {"presets": PRESETS}


# ------------------------------------------------------------------ security filtering
def _filter_to_group(ad: AD, guid: str, group_dn: str):
    from .gpo import _gpo_dn
    g = ad.get(group_dn, ["objectSid", "objectClass"])
    if not g:
        raise HTTPException(404, "Security filtering group not found")
    gsid = adutil.first(g, "objectSid")
    gdn = _gpo_dn(ad, guid)
    cur = sdmod.parse(ad.get_sd(gdn, 0x04))
    aces = [a for a in cur["dacl"]["aces"]
            if not (a.get("sid") == "S-1-5-11" and a["type"] == "allow_object" and (a.get("object_type") or "").lower() == APPLY_GP)]
    # Authenticated Users keep Read (needed since MS16-072); only the group gets Apply Group Policy
    aces.append({"type": "allow", "type_id": 0, "flags": 0x02, "mask": sdmod.GENERIC_READ_DS, "sid": gsid})
    aces.append({"type": "allow_object", "type_id": 5, "flags": 0x02, "mask": 0x100, "sid": gsid, "object_type": APPLY_GP})
    cur["dacl"]["aces"] = sdmod.canonicalize(aces)
    ad.set_sd(gdn, sdmod.serialize({"revision": 1, "control": cur["control"], "owner": None, "group": None,
                                    "sacl": None, "dacl": cur["dacl"]}), 0x04)


def _refresh_sysvol_acl(ad: AD, guid: str):
    """Give the GPO's SYSVOL folder the ACL derived from its (changed) AD permissions."""
    from . import gpo as gpomod
    from ..sysvol import open_sysvol
    ssh = ad.dc.get("ssh") or {}
    if ad.dc.get("type") != "windows" and ssh.get("enabled") and gpomod._port_open(ssh.get("host") or ad.dc["host"], int(ssh.get("port") or 22)):
        return gpomod._sysvolreset(ad)
    with open_sysvol(ad) as fs:
        return gpomod._stamp_acl(ad, fs, guid, recursive=True)


# ------------------------------------------------------------------ deploy
@router.post("/deploy")
def deploy(b: DeployIn, ad: AD = Depends(ad_dep)):
    from . import gpo as gpomod
    from .sysvolsync import push_everywhere
    from ..sysvol import open_sysvol
    errs = _validate(b)
    if errs:
        raise HTTPException(400, "; ".join(errs))
    if b.link_to and not b.dry_run:
        permissions.require(ad.session, "gpo.link")
    gpo_name = (b.gpo_name or f"Software - {b.software}").strip()
    filename = _filename(b)
    dom = ad.info["domain"].lower()
    slug = _slug(b.software)
    script_rel = f"Machine/Scripts/Startup/adac-install-{slug}.ps1"
    # where computers find the installer and the script (filled in with the GUID once the GPO exists)
    unc_tpl = f"\\\\{dom}\\SysVol\\{dom}\\Policies\\{{GUID}}\\Machine\\Scripts\\Startup\\"
    installer_path = (unc_tpl + filename) if b.source.mode == "upload" else b.source.unc.strip()
    plan = [f"Create GPO “{gpo_name}”",
            f"Computer startup script {script_rel.split('/')[-1]} (PowerShell, runs as SYSTEM)",
            {"upload": f"Copy the uploaded installer {filename} into the GPO's SYSVOL folder (replicates with the GPO)",
             "url": f"Each computer downloads {b.source.url}", "unc": f"Each computer copies {b.source.unc}"}[b.source.mode]]
    if b.wait_for_network:
        plan.append("Computers wait for the network at startup (so the script can reach SYSVOL / the download)")
    if b.filter_group:
        plan.append(f"Applies only to members of {adutil.rdn_value(b.filter_group)} (security filtering)")
    plan += [f"Link to {adutil.rdn_value(x)}" for x in b.link_to] or ["Not linked yet: link it to an OU to start installing"]
    plan.append("Copy the GPO to every Samba DC")
    script_preview = build_script(b, installer_path, filename)
    if b.dry_run:
        return {"plan": plan, "script": script_preview, "gpo_name": gpo_name, "filename": filename}
    if any((adutil.first(g, "displayName", "") or "").lower() == gpo_name.lower()
           for g in ad.search("CN=Policies,CN=System," + ad.base, "(objectClass=groupPolicyContainer)", attrs=["displayName"], scope="one")):
        raise HTTPException(409, f"A GPO named “{gpo_name}” already exists")

    steps, warnings = [], []
    def step(label, ok=True, detail=""):
        steps.append({"label": label, "ok": ok, "detail": detail})

    created = gpomod.create_gpo(gpomod.CreateIn(name=gpo_name), ad)
    guid = created["guid"]
    warnings += created.get("warnings") or []
    step(f"Created GPO “{gpo_name}”", True, guid)
    unc_dir = unc_tpl.replace("{GUID}", guid)
    installer_path = (unc_dir + filename) if b.source.mode == "upload" else b.source.unc.strip()
    try:
        # the script first: creates Machine/Scripts/Startup with the right permissions
        r = gpomod.save_gpo_file(gpomod.FileIn(guid=guid, path=script_rel, content=build_script(b, installer_path, filename),
                                               encoding="utf-8-sig"), ad)
        warnings += r.get("warnings") or []
        step("Wrote the install script", True, unc_dir + script_rel.split("/")[-1])
        if b.source.mode == "upload":
            path, _ = _upload_file(b.source.token)
            with open(path, "rb") as f:
                data = f.read()
            with open_sysvol(ad) as fs:
                fs.write(gpomod._in_gpo(guid, f"Machine/Scripts/Startup/{filename}"), data)
            step(f"Copied the installer {filename}", True, f"{len(data) / 1048576:.1f} MB")
        ini = ("\r\n[Startup]\r\n0CmdLine=powershell.exe\r\n"
               f"0Parameters=-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{unc_dir}{script_rel.split('/')[-1]}\"\r\n")
        r = gpomod.save_gpo_file(gpomod.FileIn(guid=guid, path="Machine/Scripts/scripts.ini", content=ini, encoding="utf-16"), ad)
        warnings += r.get("warnings") or []
        step("Registered the startup script (scripts.ini)", True)
        if b.wait_for_network:
            gpomod.save_gpo_file(gpomod.FileIn(guid=guid, path="Machine/Registry.pol", entries=[
                {"key": "Software\\Policies\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "value": "SyncForegroundPolicy",
                 "type": "REG_DWORD", "data": 1}]), ad)
            step("Computers wait for the network at startup", True)
        if b.filter_group:
            _filter_to_group(ad, guid, b.filter_group)
            w = _refresh_sysvol_acl(ad, guid)
            if w:
                warnings.append(w)
            step(f"Security filtering: only {adutil.rdn_value(b.filter_group)}", True)
        else:
            w = _refresh_sysvol_acl(ad, guid) if b.source.mode == "upload" else None
            if w:
                warnings.append(w)
        for c in b.link_to:
            try:
                gpomod.link(gpomod.LinkIn(container=c, gpo_dn=gpomod._gpo_dn(ad, guid)), ad)
                step(f"Linked to {adutil.rdn_value(c)}", True)
            except (HTTPException, LdapError) as e:
                step(f"Link to {adutil.rdn_value(c)}", False, getattr(e, "detail", None) or getattr(e, "message", str(e)))
        p = push_everywhere(ad, [guid])
        if p.get("error"):
            step("Copy to the other DCs", False, p["error"])
        elif p["targets"]:
            bad = [x for x in p["results"] if not x["ok"]]
            step("Copy to the other DCs", not bad, "Copied to " + ", ".join(sorted({x["host"].split(".")[0] for x in p["results"] if x["ok"]}))
                 + ("; failed: " + "; ".join(f"{x['host']}: {x['error']}" for x in bad) if bad else ""))
    except (HTTPException, LdapError, RemoteError) as e:
        msg = getattr(e, "detail", None) or getattr(e, "message", str(e))
        step("Stopped", False, msg)
        audit(ad, "macro.software_deploy", gpo_name, False, {"guid": guid, "error": msg})
        return {"ok": False, "guid": guid, "gpo_name": gpo_name, "steps": steps, "warnings": warnings,
                "error": f"{msg}. The GPO “{gpo_name}” was created but is incomplete: fix the problem and delete it, or finish it in Group Policy."}
    rec = {"software": b.software, "gpo_name": gpo_name, "guid": guid, "installer": filename, "source": b.source.mode,
           "detect": b.detect.dict(), "filter_group": b.filter_group, "links": b.link_to,
           "created": dt.datetime.now(dt.timezone.utc).isoformat(), "by": ad.session.actor, "domain": dom}
    db.doc_save("sw_deployments", rec)
    audit(ad, "macro.software_deploy", gpo_name, True, {"guid": guid, "software": b.software, "source": b.source.mode,
                                                         "installer": filename, "links": b.link_to, "filter": b.filter_group})
    return {"ok": all(s["ok"] for s in steps), "guid": guid, "gpo_name": gpo_name, "steps": steps, "warnings": warnings,
            "script_path": unc_dir + script_rel.split("/")[-1]}


@router.get("/deployments")
def deployments(ad: AD = Depends(ad_dep)):
    from .gpo import _gpo_dn
    out = []
    for d in db.doc_list("sw_deployments"):
        if d.get("domain") and d["domain"] != ad.info["domain"].lower():
            continue
        d["exists"] = bool(ad.get(_gpo_dn(ad, d["guid"]), ["1.1"]))
        out.append(d)
    return {"deployments": sorted(out, key=lambda x: x.get("created", ""), reverse=True)}
