# Directory Admin Center

A self-hosted web console for Active Directory (Samba AD DC or Windows Server). It runs in a single Docker container, is served over HTTPS, and follows the look of the Microsoft 365 admin center.

- **Sign in with AD.** The console binds to your DC as you. Every change runs under your own account, so AD's metadata, auditing and ACLs attribute it to you. Only members of Domain Admins, Enterprise Admins, BUILTIN\Administrators, or groups you allow can sign in.
- **Directory management.** Covers users, groups, computers, contacts and OUs:
  - create, edit, move, rename and delete objects
  - reset passwords, unlock, enable or disable accounts, set expiry and UAC flags
  - manage group membership, including nested groups
  - read LAPS passwords
  - protect objects from accidental deletion
  - edit ACLs (Security tab)
  - edit any attribute with schema assistance
  - browse the raw directory in Explorer and restore deleted objects
- **Onboarding and offboarding macros.** The macro author picks which fields the operator fills in. Everything else is computed from templates, for example `{givenName|first:1|lower}{sn|lower}`. Macros support bulk CSV onboarding, dry-run previews, and per-step control over offboarding.
- **Microsoft 365 (optional).** Off and hidden until you connect a tenant; without one, nothing contacts Microsoft. Connect a tenant (Settings > Microsoft 365) and create someone's Microsoft account and mailbox together with their AD user, from the Add user dialog or an onboarding macro. Assign licences, edit details, reset passwords, block sign-in and sign people out. The console signs in to Microsoft Graph as an app you register, with a certificate or client secret, and shows which permissions are missing. The accounts aren't synced; tenants that use Entra Connect are detected, and "create both" is off there.
- **Google Workspace (optional).** Connect it with a service account (Settings > Google) and create someone's Google account and Gmail together with their AD user. Edit, block, reset passwords. Consumer @gmail.com accounts can't be created by any program.
- **Stalwart mail server (optional).** Connect it (Settings > Mail server); the console makes itself an account there that can only manage ordinary accounts. Either link it to AD, so people use their AD password for email and a mailbox appears by itself, or let the console create separate mail accounts.
- **One reset for all accounts.** Reset password on an AD user can set the same new password in AD, Google, Microsoft 365 and on the mail server, with a result for each. Offboarding can block all of them.
- **Alerts and email** (the bell in the header; Settings > Alerts & email). Watches in the background, also when nobody is signed in: DCs that don't answer, names that can't be looked up, replication, backups, certificates, lockouts, repeated wrong passwords, administrator group changes, new or deleted users, failed console sign-ins. Custom alerts look for your own text in console actions, AD changes or a Samba DC's log. Each can go to the bell, by email (SMTP) or both; emails are grouped. Watching inside AD needs the service account.
- **Container DNS** (Settings > DNS). Point the whole container at other DNS servers, usually your DCs, with a test before it's saved.
- **Reset** (Settings > Reset). Clear stored data by kind, or factory reset this software to admin / admin. AD and the DCs are never touched.
- **Custom macros** (Macros > Custom macros). Build your own from 24 kinds of step: change accounts and groups, create objects, DNS records, GPO links, LDAP reports, commands on a DC, web service messages. Ask for fields, run on picked objects / an OU / a group / an LDAP filter, with conditions and previews. Any macro can be shown in the quick actions. Every step needs its usual permission from whoever saves and whoever runs it.
- **Live activity** (under Home). DC health, lockouts, wrong passwords, sign-ins and directory changes as they happen over LDAPS; a Samba DC's own logs over SSH; things that need attention.
  - **Live hits:** one line per sign-in and per use of LDAP, file shares or RPC on every Samba DC, merged: who (user@domain), a best guess at the activity (a computer using LDAP and SYSVOL together is most likely a Group Policy refresh), computer and IP, protocol, realm, DC and result. Read from each DC's sign-in log (Samba's auth audit at level 4) over SSH. The DC can't see which program on the computer asked.
- **Certificates** (under Live activity). A certificate authority: create (wizard) or import root and intermediate CAs, RSA or ECDSA; issue web, DC (LDAPS), computer, user and code-signing certificates; approve certificate requests; revoke and publish CRLs; set up LDAPS on Samba DCs with your own CA (checks the server, issues, installs, restarts, tests it like a client, and puts the old files back if it fails); publish CAs to Active Directory. Private keys are encrypted at rest.
- **Deploy software** (Macros > Deploy software). Creates a GPO whose computer startup script (PowerShell, as SYSTEM) installs a program only where it's missing.
  - Detection: name in Programs and Features (with an optional minimum version, which also handles upgrades), a file path, or an MSI product code.
  - Installer: uploaded into the GPO's SYSVOL folder (so it replicates with the GPO), downloaded from a URL (optional SHA-256 check), or copied from a share. It runs silently: MSI with /qn and a log; EXE with presets for NSIS, Inno, WiX, InstallShield and Chromium-style installers.
  - Optional OU links, security filtering to a computer group, and "wait for the network at startup". Uses only the Scripts extension, so it works with Samba DCs. Results go to `%ProgramData%\ADAC\Software\*.log` and the Application event log (source ADAC).
- **Group membership** (Macros > Group membership). Add or remove many members across several groups.
  - Members can come from a pasted list (usernames, UPNs, email addresses, names, computers, DNs), an OU, another group (optionally nested), or an LDAP filter.
  - A preview shows what changes, what's unchanged, and entries that weren't found or were ambiguous, with CSV export. Changes are applied in batches with per-member error reporting.
- **Stale accounts** (Macros > Stale accounts). Finds users and computers with no sign-in for N days (at least 14), then disables, moves or deletes the ones you tick.
  - Last activity is the newest of lastLogonTimestamp, lastLogon on the console's DC and, for computers, the machine password date. Accounts that never signed in count once they're older than N days.
  - Never touches DCs, built-in accounts, your own account or the service account. By default it also skips adminCount=1 accounts, users with an SPN, and members of groups you exclude.
  - Every account is re-read before it's changed and skipped if it signed in since the scan. CSV export; everything is audited.
- **Map drives & printers** (Macros > Map drives & printers). Creates a user GPO with Group Policy Preferences drive maps and shared printers, each optionally only for members of a group (item-level targeting).
- **Local admin rights** (Macros > Local admin rights). Creates a computer GPO with Group Policy Preferences that adds domain groups or users to local Administrators, Remote Desktop Users and other built-in local groups. Existing members stay; Domain Users and Domain Computers are refused.
  - Both GPP macros write the same XML GPMC writes, so the GPOs can be edited in GPMC later. Optional OU links and security filtering; copied to every Samba DC.
- **Live log for DC jobs.** Adding or removing a DC shows a terminal-style log of every command and its output as it runs.
- **Remove from the console only**, for DC entries whose domain is gone or belongs to another domain. Active Directory isn't touched.
- **Proxmox / LXC.** The add-DC checks test POSIX ACLs and `security.*` attributes on the server. When they're missing, the console shows the exact fix: back up, restore as a privileged container, `acltype=posixacl` or `acl=1`. The same appears under "How to fix" for failing SYSVOL replication. **Test** (on each row of SYSVOL replication, and in the Proxmox card of Add a domain controller) checks an existing DC for real: disk, Samba ACLs, SYSVOL permissions, files against the PDC's, and SMB access.
- **Domain settings.** Default password policy and fine-grained password policies (FGPP), FSMO roles and transfer, sites and subnets, trusts, enabling the Recycle Bin, and DNS zones and records.
- **Sign-in name suffixes** (Domain > Overview). Extra UPN suffixes on the same domain, so people can sign in as name@ad.example.org as well as name@ the domain's own name. Pick the suffix when adding a user or in an onboarding macro ({upn_suffix}); sign-in routes name@suffix to the right domain.
- **Group Policy, no SSH needed.**
  - Create, link, enforce, disable and delete GPOs; edit Registry.pol in a form; edit any SYSVOL file. Versions and client-side extensions (CSEs) are bumped correctly; a settings report is generated from the policy files.
  - SYSVOL is reached over **SMB as the signed-in user**, like GPMC. The GPO folder gets the file-system ACL derived from the GPO's AD permissions, so `samba-tool ntacl sysvolcheck` and GPMC consistency checks pass.
  - Per DC you can choose Automatic (SMB, then SSH), SMB only or SSH only.
  - **Samba DCs:** any Domain Admin can edit existing policy files over SMB. *Creating* GPOs or new policy files needs Unix permissions that only root can set under SYSVOL. So unless you're signed in as the built-in Administrator (RID 500, mapped to root), the console needs SSH to that DC to run `samba-tool ntacl sysvolreset` afterwards, which it does automatically. Without SSH it refuses with an explanation rather than create a GPO nobody can edit. Windows DCs don't have this limitation.
- **SYSVOL consistency** (Group Policy > SYSVOL consistency). Compares every DC's copy of the GPO files and NETLOGON scripts over SMB against AD and the PDC emulator, shows which files differ, and mirrors them from a reference DC on demand. Also re-applies SYSVOL permissions on a DC (`sysvolreset`).
- **SYSVOL replication** (Replication > SYSVOL replication). **Samba doesn't replicate SYSVOL**, so this sets it up *on the DCs*, and it keeps working when the console is down.
  - Each non-PDC Samba DC gets a systemd timer or cron job (`/usr/local/sbin/adac-sysvol-pull`). It pulls SYSVOL from the PDC emulator with rsync over SSH, then runs `sysvolreset` when something changed.
  - The DC signs in to the PDC with its own key, which the PDC only accepts for a read-only rsync of SYSVOL.
  - The page shows each DC's last run, changes and errors, and flags DCs that stopped pulling or still follow an old PDC.
  - GPO changes the console makes on a non-PDC DC are copied to the PDC immediately. Snapshot restores of GPOs are copied to every Samba DC immediately.
- **Add a domain controller** (Replication > Add a domain controller). Turns a Linux server into an additional Samba DC over SSH.
  - Read-only checks come first: root, name conflicts, existing Samba database, packages, ports in use, reachability of the join DC, clock skew and your Domain Admin rights. You then confirm the server's SSH host key.
  - **In a Docker container** (a Linux host with Docker Engine): the console builds an image and starts the container over SSH to the host, or writes a compose file. The container uses the host's network on one address, SSH into it answers on its own port (2222) with a key only the console has, and its data is in named volumes. It also works for the first DC of a new domain. The console itself never gets access to Docker.
  - The setup then installs Samba (apt), backs up the configs and runs `samba-tool domain join … DC` as you. It sets up Kerberos and DNS, starts Samba, adds the DC to the console, makes the first SYSVOL copy through the new DC's own replication job, and checks `drs showrepl`.
  - After that the DCs replicate by themselves. Replication > Status (with the end-to-end test) shows whether changes reach the new DC. The last step checks both directions: that the new DC receives changes, and that its partner can pull from it.
- **Remove a domain controller** (Domain controllers > the bin icon on a Samba DC).
  - Read-only checks first: other DCs remain, the console uses another DC, no FSMO roles (move them first), another GC exists, Domain Admin rights.
  - **Online DC:** runs the KCC, checks its partner can pull its last changes, then `samba-tool domain demote` on the DC over SSH. Optionally wipes the server's stale AD database (it holds password hashes) so it can be reused or joined again.
  - **Offline DC:** removed as a dead DC from another DC (`--remove-other-dead-server`).
  - Then: removes its SYSVOL replication key from the PDC, its empty Sites entry and leftover computer account, any DNS records still pointing at it, and its console entry. Finally it runs the KCC on the remaining DCs.
  - A DC that can't hand over its changes is refused with the reason. The "remove it anyway" option stops it and removes it as dead; changes made only on it are lost.
  - Re-adding a DC under a name removed in the last ~10 hours: the other DCs may still cache Kerberos tickets for the old one and can't pull from the new one until they expire or Samba restarts on them. Both wizards warn about this.
- **Role migration** (Domain > Role migration). Moves the FSMO roles (plus the DNS partition roles) to another DC with pre-flight checks (reachability, replication health of the relevant partitions, clocks, GC, SYSVOL freshness), transfer or seize (seize is refused while the old holder still answers), per-role verification and a post-move checklist. Role holders are read from every DC so an unreplicated view can't mislead. Can also clean up a dead Samba DC (`samba-tool domain demote --remove-other-dead-server`).
- **Configuration snapshots** (Backup & restore > Snapshots). Point-in-time copies of OUs, users, groups and memberships, computers, contacts, explicit permissions, GPOs (with SYSVOL files, links, WMI filters), DNS zones and records, password policies and sites.
  - **Compare** any snapshot with AD now, or with another snapshot. Objects deleted and recreated since show as "replaced".
  - **Restore** selectively from a reviewable plan. Deleted objects come back from Deleted Objects with their original SID where possible; otherwise they're recreated, and users get a new one-time password.
  - Snapshots are encrypted at rest. They can be downloaded and uploaded, e.g. to rebuild a lab from production's structure. Passwords, LAPS and BitLocker secrets are never included.
- **DC backups** (Backup & restore > DC backups). Full `samba-tool domain backup offline` archives taken over SSH, including password hashes and keys, for disaster recovery.
  - Streamed into the data volume and encrypted with AES-256-GCM; downloads are decrypted on the fly.
  - Daily schedule with retention, plus optional scheduled configuration snapshots through the service account.
  - The page includes restore instructions.
- **Roles** (Settings > Roles). Define what local and SSO users may change from about 30 permissions (e.g. a Helpdesk role that can only reset passwords, unlock accounts and edit group members). They're enforced on the server for every request, and anything unmapped is denied by default. AD sign-ins remain governed by AD's own permissions.
- **Two-step sign-in** (account menu; policy in Settings > Sign-in). TOTP codes from any authenticator app for AD and local accounts, optional or required, with one-time recovery codes. Each code works once, and secrets are stored encrypted. If the last administrator is locked out: `docker exec -it ad-admin-center python -m app.totp list`, then `... app.totp reset NAME`.
- **Single sign-on** (Settings > Single sign-on). OpenID Connect (authentik, Keycloak, Entra ID, Okta…) with PKCE and full ID-token validation; console roles come from the groups claim. SSO users manage AD through the service account (the provider doesn't share AD passwords), and are audited by name.
- **Replication** (left nav).
  - **Status:** every DC's inbound replication per partner and partition, read live over LDAP (`repsFrom`) as you, with no SSH. Shows last success, failures and the last error, like `repadmin /showrepl` across all DCs.
  - **Topology & settings:** site links (cost, interval, change notification), sites, per-DC options (global catalog, disable inbound/outbound replication) and connection objects.
  - **Logs:** replication changes made in the console, plus the DC's own replication log and `showrepl` output over SSH.
  - "Replicate now" and "Run KCC" need SSH to the destination DC.
- **Configuration changes over SSH.**
  - **smb.conf:** validated with `testparm`, backed up and reloaded on save.
  - **Services:** start, stop and restart.
  - **Console:** a remote shell, plus `samba-tool` run as you.
- **Multiple DCs and domains.** Includes a health dashboard and a DC switcher in the header, and sessions fail over automatically to another DC in the same domain. **Settings → Sign-in** sets the default DC, whether people can choose another one on the sign-in page, and whether `user@domain` sign-ins go to that domain's DC automatically. The browser remembers each person's last choice.
- **Optional service account.** Lets *local* console users (helpdesk, read-only) work without their own AD admin accounts. Their actions are audited under their own names.
- **Audit log.** Every change is recorded with who, what, which DC and the result, and can be exported to CSV.

## Requirements

- A Docker host (Linux, or Docker Desktop on Windows/macOS) that can reach your DCs on LDAPS (636) or LDAP with StartTLS (389), and SMB (445) for Group Policy.
- One or more Active Directory domain controllers: Samba AD DC 4.x or Windows Server. Or a fresh Debian/Ubuntu server, if you want the console to create a new domain.
- Optional: SSH to Samba DCs (root or passwordless `sudo`) for smb.conf, services, DC logs, adding and removing DCs, SYSVOL replication and DC backups.
- A current browser: Edge, Chrome or Firefox.

## Quick start

```powershell
git clone <this repository's URL> directory-admin-center
cd directory-admin-center
copy .env.example .env    # then edit AD_DOMAIN / AD_DCS (optional; you can also configure in the UI)
docker compose up -d --build
```

Open **https://&lt;docker-host&gt;:8443**. The certificate is self-signed, so accept the browser warning or install your own certificate (see below).

- If you set `AD_DOMAIN`/`AD_DCS`, sign in with an AD admin account.
- Otherwise, sign in as **Admin** with the password **admin**. You have to set your own password before anything else works; until you do, anyone who can reach the console could do it first, so do it right away. Then either:
  - **connect a domain controller you already have** (Samba or Windows). Nothing is installed or changed on it; or
  - **create a new domain** on a fresh Debian/Ubuntu server over SSH. A server that already is a DC is refused, never overwritten.

Admin is only created when there are no DCs and no local users yet, so existing installs aren't affected.

## Try it with a throw-away lab DC

`docker-compose.lab.yml` adds Samba AD DCs for `lab.test`. `dc1` provisions the domain with sample users, and `dc2` joins it so replication can be tested. `dc3` starts as a blank server (Samba installed, no domain) for trying **Replication > Add a domain controller**: use host `dc3.lab.test`, user `root` and the `LAB_SSH_PASSWORD`. Each lab DC keeps its own SSH host keys on its data volume, and runs cron for SYSVOL replication. Use the lab for evaluation only, because the containers are privileged and allow root SSH logins.

```powershell
docker compose -f docker-compose.yml -f docker-compose.lab.yml up -d --build
```

Sign in as `Administrator` with the password from `LAB_ADMIN_PASSWORD` (default in the lab compose file). To enable the features that need SSH (smb.conf, services, the console, DC logs):

1. Go to **Settings → Domain controllers → DC1** and turn on SSH with host `dc1.lab.test`, user `root`, and the password from `LAB_SSH_PASSWORD`.
2. Open **Domain controllers → Test SSH**. This pins the host key.

## Connecting to your DCs

| | Samba AD DC | Windows Server DC |
|---|---|---|
| LDAP | LDAPS 636 (default) or StartTLS 389 | LDAPS 636 (needs a DC certificate) or StartTLS |
| Password changes | require TLS (LDAPS/StartTLS) | require TLS |
| SSH features | OpenSSH + `samba-tool`, `testparm`, `smbcontrol` | OpenSSH Server + RSAT PowerShell modules (`GroupPolicy`, `DnsServer`, `ActiveDirectory`), `repadmin` |
| SSH user | root, a user with full passwordless `sudo`, or a **limited user** that may only run the console's helper as root (least privilege, see below) | a local/domain admin, or a delegated account (DnsAdmins, Group Policy Creator Owners, Event Log Readers); default shell can be cmd or PowerShell |

- **Directory changes always use LDAP as the signed-in user.**
- **Group Policy files use SMB (port 445) as the signed-in user** by default. Local console users use the service account.
- **SSH is only used for smb.conf, services, DNS writes, the console, "Replicate now"/KCC and DC log files.**
  - Samba GPO create/delete, `samba-tool` and DNS writes still authenticate to AD *as you*. Your password is passed on stdin and never appears on a command line.
  - Windows commands run as the SSH account.
- **Least-privileged SSH account on Samba DCs.** Choose "Limited helper" in Settings > Domain controllers and run the setup script it shows once as root on the DC. It creates an ordinary account whose only sudo right is `/usr/local/sbin/adac-helper`, a short script with fixed actions (config files with backups, service restarts, DC logs, the sign-in log, LDAPS certificates, SYSVOL resets and replication runs) that checks its own arguments. It refuses new smb.conf settings that would run programs as root. Adding or removing DCs, setting up SYSVOL replication and DC backups still need root or full sudo; the DC form lists what each feature needs, and Test SSH reports what the account can do.
- **Windows DCs** can use a delegated account instead of a Domain Admin; the DC form lists which group each feature needs and has a PowerShell script that creates one. Some features (Replicate now, services) still need more rights.
- **SSH host keys are pinned on first use.** Reset a pinned key in Settings if you rebuild a DC.
- **TLS verification is off by default** because most DCs use internal CAs. Turn it on per DC and paste your CA certificate to verify.

## Configuration (environment)

See `.env.example`. The main variables:

| Variable | Default | |
|---|---|---|
| `HTTPS_PORT` | 8443 | Published port |
| `AD_DOMAIN`, `AD_DCS`, `AD_DC_TYPE` | – | Bootstraps the first DC(s) on first start |
| `AD_LDAP_PORT`, `AD_USE_SSL`, `AD_START_TLS`, `AD_VERIFY_TLS` | 636 / true / false / false | LDAP transport |
| `EXTRA_ADMIN_GROUPS` | – | Extra groups allowed to sign in (`;`-separated) |
| `APP_SECRET_KEY` | generated | Fernet key for secrets at rest (stored in `/data/secret.key` if unset) |
| `SESSION_IDLE_MINUTES` / `SESSION_MAX_HOURS` | 30 / 10 | Session lifetime |
| `LOCAL_ADMIN_USER` / `LOCAL_ADMIN_PASSWORD` | – | Optional break-glass local admin |
| `TLS_HOSTNAME`, `TLS_EXTRA_SANS` | adac.local | Subject and SANs for the self-signed cert |

### Web certificate (Settings → Certificate)

| Mode | What you provide | What happens |
|---|---|---|
| **Use a CA** (recommended) | A root and intermediate CA from Certificates: imported (PEM/DER or PFX), or created with the wizard | The console issues its own server certificate for the host names you list, serves it with the intermediate, and renews it automatically (default validity 90 days). Computers that trust your root see no warnings. |
| **Upload a certificate** | Server certificate and key (PEM/DER or PFX), plus intermediates and root | Installed as-is. You replace it before it expires. |
| **Self-signed** | – | Default. A plain server certificate that is not a CA. |

- **Validation:** before anything is installed, the console checks that the key matches the certificate, the signatures and expiry dates along the chain, that the CA certificates are CA certificates with keyCertSign, and that the issuing CA's name constraints allow the host names. **Check** runs the same validation without changing anything.
- **Applying:** changes take effect on new connections immediately, with no container restart. The previous certificate and key are kept in `certs/backup/` (last 5).
- **The issuing CA key:** it is encrypted with `APP_SECRET_KEY` and never returned by the API. Use a **dedicated intermediate** with `pathlen:0` and **name constraints** limited to your domain. Without name constraints, that key could sign certificates for any site, and the console warns you about it.

**Trusting the self-signed certificate.** The generated certificate is a plain server certificate (`CA:FALSE`), not a CA, so trusting it can't be abused to impersonate other sites. To stop the browser warning on a Windows admin PC:

```powershell
docker cp ad-admin-center:/data/certs/server.crt "$env:TEMP\adac.crt"; Import-Certificate -FilePath "$env:TEMP\adac.crt" -CertStoreLocation Cert:\CurrentUser\Root
```

A new certificate is generated if the data volume is recreated, so you would need to trust it again.

**Your own certificate:** replace `certs/server.crt` and `certs/server.key` in the `adac-data` volume, then restart the container.

## Security notes

- **Sessions:** server-side and in memory. The AD password is kept encrypted in memory for the session only, so a restart signs everyone out.
- **Cookies and requests:** cookies are `HttpOnly`, `Secure` and `SameSite=Strict`. Requests are protected by a CSRF header, and failed logins are rate-limited.
- **Container:** runs as an unprivileged user. It starts as root only to hand `/etc/resolv.conf` to that user (for Settings > DNS), then drops root for good, with no way to regain it. Data (SQLite, keys, certs) lives in the `/data` volume, and stored secrets (SSH credentials, service account) are encrypted with `APP_SECRET_KEY`.
- **Network exposure:** put the console behind a VPN or reverse proxy with MFA if you expose it beyond your admin network.

## Development

- **Backend:** FastAPI, in `backend/app`. OpenAPI docs are at `/api/docs` when the container runs with `API_DOCS=1` (off by default).
- **Frontend:** React with Fluent UI v9, written in TypeScript (strict mode), in `frontend`. To run the dev server against a running backend:

```powershell
cd frontend; npm install; $env:API_TARGET="https://localhost:8443"; npx vite
```

Check the types with `npm run typecheck`. `npm run build` also type-checks, so the Docker image doesn't build with type errors.

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Please report security problems privately, as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). You can use, change and share it freely, including commercially, as long as the license notice stays with it. It comes with no warranty: test changes in a lab before using them on a production domain.

## Not affiliated with Microsoft

This is an independent project. It is not made, endorsed or supported by Microsoft or the Samba Team. Active Directory, Windows Server and Microsoft 365 are trademarks of Microsoft Corporation.
