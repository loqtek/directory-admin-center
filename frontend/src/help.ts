// Help shown by the (i) button in the top-right corner of every page.
// Keyed by route; the longest matching prefix wins. Each entry: { title, intro, sections: [[heading, text], ...] }.
// Text is plain; "**x**" renders bold.

const SSH_NOTE = 'Needs SSH to the DC (Settings > Domain controllers). Use "Test SSH" there to check the connection step by step.';

export interface HelpEntry {
  title: string;
  intro: string;
  /** [heading, text] pairs. */
  sections: [string, string][];
}

export const HELP: Record<string, HelpEntry> = {
  '/': {
    title: 'Home',
    intro: 'An overview of the domain you are signed in to.',
    sections: [
      ['Tiles', 'Counts of users, disabled and locked accounts, groups, computers and OUs. Click a tile to open the list.'],
      ['Domain controllers', 'Each configured DC with its response time. Green means it answered over LDAP just now.'],
      ['Recent activity', 'The last changes made through this console. Every change is also written in AD under your own account.'],
      ['DC switcher (top bar)', 'Which domain controller your session talks to. If it stops answering, the console fails over to another DC of the same domain automatically.'],
    ],
  },
  '/live': {
    title: 'Live activity',
    intro: 'What is happening in the domain right now. The page updates by itself; Pause stops it.',
    sections: [
      ['Overview', 'Whether each DC answers (asked over LDAPS every 15 seconds), who is locked out, and things that need attention: replication, clocks, expiring passwords and certificates.'],
      ['Sign-ins', 'Lockouts, wrong passwords and last sign-ins come from the DCs over LDAPS. Samba only counts wrong passwords when the domain has a lockout policy. **Record sign-ins** shows every attempt with where it came from; it adds one line to that DC\'s smb.conf and restarts Samba on it.'],
      ['Directory changes', 'Every object created, changed or deleted, with the attributes that changed, read over LDAPS from the DC you\'re connected to. The directory doesn\'t record who made a change.'],
      ['Console', 'What people do in this console, as it happens. The full history is in the Audit log.'],
      ['Live hits', 'One line per sign-in and per use of LDAP, file shares (SMB) or RPC, on every Samba DC that records sign-ins, merged into one list: who (user@domain), what they were probably doing, the computer and IP address, how (protocol), realm, DC and result. The DC never sees which program on the computer asked, so the activity is a **best guess** from the pattern: a computer using LDAP and SYSVOL within a minute is most likely a Group Policy refresh. DCs that only record sign-ins (an older setting) show an **Update** button on the Sign-ins tab.'],
      ['DC logs', 'Follows a Samba DC\'s own logs over SSH (LDAP has no access to log files). The reader stops by itself when you leave the page.'],
      ['Staying signed in', 'Automatic updates don\'t count as activity: after the idle time without mouse or keyboard, you\'re signed out as usual.'],
    ],
  },
  '/certificates': {
    title: 'Certificates',
    intro: 'Your own certificate authority: issue certificates, approve requests and revoke.',
    sections: [
      ['Root and intermediate', 'Computers trust the **root CA**. The **intermediate CA** under it signs everyday certificates, so the root\'s key can be taken offline (Authorities > menu > Take the private key offline). Create both with the wizard, or import yours.'],
      ['RSA or ECDSA', 'ECDSA is smaller and faster and works everywhere current. Choose RSA for old devices.'],
      ['Kinds of certificate', '**Web server** for HTTPS, **Domain controller** for LDAPS (the LDAPS tab issues and installs these for you), **Computer** for Wi-Fi or VPN, **User** for people, **Code signing** for scripts.'],
      ['Requests', 'Someone sends a certificate request (CSR), or just what they need; a person with the Issue permission checks the names and approves or denies it.'],
      ['Trust it in the domain', 'Publishes the CA in Active Directory, so every domain-joined Windows computer trusts its certificates. Leave "signing in" off unless you use smart cards: with it on, whoever can issue certificates here can sign in as anyone.'],
      ['LDAPS', 'Shows the certificate each DC really serves, checked the way a client would. Out of the box Samba makes its own temporary one, which no client can verify. **Set up LDAPS** checks the DC over SSH, issues a certificate from your CA, installs it, restarts Samba and tests it. If Samba doesn\'t come back with it, the old files are put back.'],
      ['Trusting LDAPS on clients', 'Clients need your **root CA**: publish it to the domain for Windows computers, and copy the .crt to Linux servers, appliances and apps. They have to connect by a name in the certificate, not by IP address.'],
      ['Renewing LDAPS', 'The console warns 30 days ahead. **Renew** issues a new certificate and installs it the same way.'],
      ['Verify LDAPS with it', 'The console then checks each DC\'s certificate on every connection. A DC is only switched over once that works for it.'],
      ['Revoking', 'Adds the certificate to the CA\'s revocation list. Programs only notice if they can download that list: set its web address before issuing certificates (Authorities).'],
    ],
  },
  '/users': {
    title: 'Users',
    intro: 'Create, find and manage user accounts. Click a name to open its properties.',
    sections: [
      ['Filters', '**Status** shows enabled, disabled or locked accounts; **OU** limits the list to one organizational unit and below.'],
      ['Commands', '**Reset password** sets a new password (optionally generated) and can force a change at next logon. **Enable / Disable** blocks or allows sign-in. **Unlock** clears a lockout after too many bad passwords. **Offboard** runs an offboarding macro. **Move** puts the account in another OU (Group Policy and delegation follow the OU).'],
      ['Properties panel', '**Account** holds the sign-in options (password never expires, smart card required, etc.) and expiry. **Member of** shows group memberships, including nested ones. **Attribute editor** shows every AD attribute. **Security** is the account\'s access control list.'],
    ],
  },
  '/microsoft': {
    title: 'Microsoft 365',
    intro: 'Accounts in your Microsoft 365 tenant: create them, assign licences, reset passwords and block sign-in.',
    sections: [
      ['Two accounts, not one', 'Someone\'s AD account and Microsoft account are separate. They can start with the same temporary password, but changing one later doesn\'t change the other, and disabling someone in AD doesn\'t block their email. The **Microsoft 365** tab of an AD user shows the account with the same email address.'],
      ['Creating both', 'Tick **Also create a Microsoft 365 account** when adding a user, or turn it on in an onboarding macro. The address, domain and licences are checked first, so nothing is created if they can\'t work.'],
      ['Licences and email', 'A mailbox comes with a licence marked **mailbox**. Taking it away deletes the mailbox after about 30 days.'],
      ['Blocking', '**Block sign-in** also signs them out. Mail keeps arriving.'],
      ['Synced tenants', 'If Entra Connect copies your AD to Microsoft, it creates and updates those accounts itself. Here you can still assign their licences.'],
    ],
  },
  '/google': {
    title: 'Google Workspace',
    intro: 'Accounts in your Google Workspace: create them, reset passwords and block sign-in.',
    sections: [
      ['Creating both', 'Tick **Also create a Google account** when adding a user, or turn it on in an onboarding macro. Gmail comes by itself when your organization has licences for it.'],
      ['Passwords', '**Reset password** on the AD user can change the AD and Google password together. If someone changes their own password, the other one stays as it was.'],
      ['Which account is whose', 'An AD user and a Google account belong together when the Google address is the user\'s Email or sign-in name in AD.'],
    ],
  },
  '/mail': {
    title: 'Mail server',
    intro: 'Mailboxes on your Stalwart mail server.',
    sections: [
      ['Linked to AD', 'The mail server asks AD who people are, so there is one password. An AD user with an email address has a mailbox; it appears at the first sign-in or message.'],
      ['Separate accounts', 'Without the link, accounts and their passwords are kept by the mail server, and the console creates them.'],
      ['Blocking', 'They can\'t sign in or send, but mail keeps arriving. Someone disabled in AD can\'t sign in to a linked mail server either, but a webmail page they still have open can keep working; blocking them here ends that at once. The offboarding step **Block their Google, Microsoft 365 and mail server accounts** does it for you.'],
    ],
  },
  '/contacts': { title: 'Contacts', intro: 'Mail contacts: people outside the organization who appear in the address book. They cannot sign in.', sections: [] },
  '/recycle-bin': {
    title: 'Deleted objects',
    intro: 'Objects deleted from AD that can still be restored.',
    sections: [
      ['States', '**Restorable** (Recycle Bin on): comes back with all attributes and group memberships. **Tombstone** (Recycle Bin off): comes back, but most attributes and memberships are lost. **Recycled**: past the deleted-object lifetime, cannot be restored.'],
      ['AD Recycle Bin', 'Turning it on is permanent and needs forest functional level 2008 R2 or newer. It only protects objects deleted after it is enabled.'],
      ['Restore to', 'Leave empty to restore to the original OU. If that OU was deleted too, restore it first or choose another location.'],
    ],
  },
  '/groups': {
    title: 'Groups',
    intro: 'Security groups grant permissions; distribution groups are mailing lists only.',
    sections: [
      ['Scope', '**Global**: members from this domain, usable anywhere in the forest. **Domain local**: members from anywhere, usable for permissions in this domain. **Universal**: members and use across the forest (stored in the global catalog).'],
      ['Members', 'Open a group to add or remove members. Nested groups count: members of a member group get the same access.'],
    ],
  },
  '/computers': {
    title: 'Computers',
    intro: 'Computer accounts of domain-joined machines and domain controllers.',
    sections: [
      ['Account options', 'A computer changes its own account password automatically, so user password options do not apply. You can disable the account (the machine can no longer authenticate) and set delegation.'],
      ['Delegation', '**Unconstrained** lets the computer impersonate users to any service and is risky. **Constrained** limits it to the services (SPNs) you list; "any authentication protocol" allows protocol transition.'],
      ['Reset account', 'Fixes a broken trust relationship. The machine must then be rejoined (or its secure channel reset).'],
      ['LAPS', 'If Windows LAPS is in use, the managed local administrator password is shown to people allowed to read it.'],
      ['Pre-stage', 'Create the computer account before joining, in the right OU, so its policies apply from the first boot.'],
    ],
  },
  '/ous': {
    title: 'Organizational units',
    intro: 'Folders that organize objects. Group Policy is linked to OUs and permissions can be delegated per OU.',
    sections: [['Protect from accidental deletion', 'Adds a deny-delete entry for Everyone, as in ADUC. Untick it in the OU\'s Security tab before deleting the OU.']],
  },
  '/macros/onboard': {
    title: 'Onboard a user',
    intro: 'Create a user with a macro: you fill in only the fields the macro asks for; everything else (username, email, OU, groups, password) is computed from its templates.',
    sections: [
      ['Preview', 'Shows exactly what will be created and flags duplicates (username, UPN) before anything is written.'],
      ['Bulk CSV', 'Download the template, fill one row per person, upload, preview, then create. Results can be exported.'],
    ],
  },
  '/macros/offboard': {
    title: 'Offboard a user',
    intro: 'Run a leaver macro on an account: disable it, reset the password, remove groups, stamp the description, move it, and so on.',
    sections: [['Steps', 'Steps marked as locked by the macro author always run; the others can be unticked. Removed groups are recorded in the audit log so access can be restored.']],
  },
  '/macros/software': {
    title: 'Macros · Deploy software',
    intro: 'Creates a GPO that installs a program on computers that don\'t have it yet. It uses a computer startup script, so it works with Samba DCs (no software-installation CSE needed).',
    sections: [
      ['How it works', 'At startup, as SYSTEM, each computer runs the generated PowerShell script: if the detection rule says the program is missing, it fetches the installer and runs it silently. The result goes to %ProgramData%\\ADAC\\Software\\<name>.log and the Application event log (source ADAC: 1001 installed, 1002 failed, 1003 installed but not detected).'],
      ['Installer source', '**Upload**: stored in the GPO\'s SYSVOL folder and replicated with it (fine for installers up to a few hundred MB). **URL**: each computer downloads it; add the SHA-256 so a changed file is refused. **Share**: Domain Computers need read access.'],
      ['Silent arguments', 'MSI packages always run with /qn /norestart and a verbose log. EXE installers need their own silent switch (/S for NSIS, /VERYSILENT for Inno Setup, /quiet for WiX…). Without it the install waits for a click that never comes.'],
      ['Detection', 'Name in Programs and Features (wildcards, optional minimum version so older versions get upgraded), a file that must exist, or an MSI product code. A wrong rule reinstalls at every startup: event 1003 tells you.'],
      ['Which computers', 'Link the GPO to OUs that contain the computers. Optionally limit it to a computer group (security filtering); Authenticated Users keep Read, as Microsoft requires since MS16-072.'],
      ['Timing', 'Computers install at their next restart after they see the GPO. "Wait for the network at startup" makes sure SYSVOL and downloads are reachable when the script runs.'],
    ],
  },
  '/macros/groups': {
    title: 'Macros · Group membership',
    intro: 'Add or remove many members to/from one or more groups in one go.',
    sections: [
      ['Who', '**Paste a list**: usernames, UPNs, email addresses, display names, computer names (with or without $) or DNs, one per line or comma separated. **OU**: everyone in it (optionally sub-OUs). **Group**: copy another group\'s members (optionally nested). **LDAP filter**: anything you can express, e.g. (department=Sales).'],
      ['Preview', 'Shows per group what will be added/removed and what stays unchanged, plus entries that weren\'t found or matched several objects (those are skipped). Export it as CSV before applying.'],
      ['Applying', 'Changes are written in batches; a failure is retried one by one so you see exactly which member failed. Every group change is in the audit log.'],
    ],
  },
  '/macros/stale': {
    title: 'Macros · Stale accounts',
    intro: 'Find users and computers that haven\'t been used for a while, then disable, move or delete them.',
    sections: [
      ['How "inactive" is decided', 'The newest of lastLogonTimestamp (replicated to every DC, but only updated every 9–14 days), lastLogon on the DC the console uses, and for computers the machine password date (a running domain member changes it every 30 days). Accounts that never signed in are listed once they are older than the window. Use 60–90 days for users and 90+ for computers.'],
      ['Never touched', 'Domain controllers, built-in accounts (Administrator, Guest, krbtgt), critical system objects, your own account and the console\'s service account. By default also accounts with adminCount=1 (members of protected groups such as Domain Admins), user accounts with a servicePrincipalName (service accounts) and members of groups you exclude.'],
      ['Actions', '**Disable** (optionally noting the date and last sign-in in the description), **Move** to an OU such as "Disabled" (disabling too, by default) or **Delete**. Before changing an account the console reads it again and skips it if it signed in since the scan. Disable and move first, and delete later: deleted accounts lose their group memberships, and without the AD Recycle Bin they can\'t be fully restored.'],
      ['Export', 'Export the list as CSV before acting; every change is in the audit log.'],
    ],
  },
  '/macros/drives': {
    title: 'Macros · Map drives & printers',
    intro: 'Creates a GPO with Group Policy Preferences that maps network drives and connects shared printers for users, each optionally only for members of a group.',
    sections: [
      ['Which users', 'These are user settings: link the GPO to the OUs that contain the **users** (not the computers). Each drive or printer can be limited to a group (item-level targeting), so one GPO can serve a whole department tree.'],
      ['Drives', 'Uses the "Update" action: the drive is created if missing and its path/label kept up to date; other drives are left alone. Users need permission on the share itself.'],
      ['Printers', 'Since the 2021 PrintNightmare fixes, Windows only lets standard users connect to a shared printer if its driver is already installed or the print server is approved through "Point and Print Restrictions" / "Package Point and Print - Approved servers" (computer policy).'],
      ['Changing it later', 'The XML is the same GPMC writes, so the GPO can be opened in the Group Policy Management Editor (User Configuration > Preferences > Windows Settings > Drive Maps / Control Panel Settings > Printers).'],
    ],
  },
  '/macros/localadmin': {
    title: 'Macros · Local admin rights',
    intro: 'Creates a GPO that adds domain groups or users to local groups (Administrators, Remote Desktop Users, ...) on the computers it applies to.',
    sections: [
      ['How it works', 'Group Policy Preferences "Local Users and Groups" with the Update action: listed members are added, existing members (including the local Administrator account) stay.'],
      ['Which computers', 'Link the GPO to OUs that contain the **computers**. Optionally limit it to a computer group (security filtering). Don\'t link it to the Domain Controllers OU: DCs have no local groups, so it would change the domain\'s built-in groups instead.'],
      ['Good practice', 'Use a dedicated group per scope (for example "Workstation Admins - Sales") rather than individual users, and keep it out of Domain Admins. Domain Users, Domain Computers and Authenticated Users are refused.'],
    ],
  },
  '/macros/custom': {
    title: 'Macros · Custom macros',
    intro: 'Build your own macros from steps.',
    sections: [
      ['What it asks', 'Fields that whoever runs it fills in: text, dates, lists, users, groups, OUs and so on. Each gets a name in braces, such as {reason}, to use in the steps.'],
      ['What it works on', 'Nothing in particular, objects the person picks, everything in an OU, the members of a group, or the matches of an LDAP filter (at most 500). The steps run once for each.'],
      ['Steps', 'Run in order. Change accounts and groups, create things, DNS records, GPO links, find and list objects, run a command on a DC, or send a message to Teams, Slack and the like. A step can depend on a field, and can be set to carry on after a failure.'],
      ['Placeholders', '{field} is a field, {target.attribute} an attribute of the object being worked on, such as {target.mail}. Also {date}, {operator}, {domain}. Filters: {field|lower}, upper, first:N, replace:a:b …'],
      ['Commands', 'Placeholders reach the command as values and can\'t become part of it. Don\'t put quotes around them.'],
      ['Quick actions', 'Turn on **Show in quick actions** to put the macro in the list at the bottom of the menu and on Home, in alphabetical order. Onboarding and offboarding macros have the same switch.'],
      ['Permissions', 'Every step needs its usual permission, from whoever saves the macro and whoever runs it. **Preview** shows what would happen without changing anything.'],
    ],
  },
  '/macros/manage': {
    title: 'Manage macros',
    intro: 'Define what operators fill in and what is computed.',
    sections: [
      ['Fields', '**Ask** shows the field to the operator, **Required** makes it mandatory, **Template** computes a value, e.g. {givenName|first:1|lower}{sn|lower}. Filters: lower, upper, title, trim, ascii, nospace, first:N, last:N, replace:a:b, default:x. Variables: {domain} {netbios} {date} {operator}, and {upn_suffix}: the sign-in suffix set under Placement (the domain unless you pick an extra one in Domain > Overview).'],
      ['Microsoft 365', 'With a tenant connected, the macro can also create the person\'s Microsoft account and mailbox. Its address, domain and licences are set in the macro.'],
      ['Groups and OU', 'Fixed groups and OU, or let the operator choose from a list, or copy groups from a template user.'],
    ],
  },
  '/gpo': {
    title: 'Group Policy',
    intro: 'Group Policy Objects (GPOs) hold settings that computers and users apply when they are in an OU the GPO is linked to.',
    sections: [
      ['Links', 'A GPO does nothing until linked. **Enforced** links win over conflicting settings further down and ignore "block inheritance". **Link order** 1 wins over 2 at the same level.'],
      ['Status', 'Turn off the computer or user half of a GPO to speed up processing or stop it applying temporarily.'],
      ['Registry / SYSVOL files', 'Settings are files in SYSVOL (Registry.pol, GptTmpl.inf, scripts, preferences). Saving bumps the GPO version so clients pick the change up at their next refresh (gpupdate /force to test).'],
      ['How files are reached', 'Over SMB as you (like GPMC), or SSH as a fallback. **Samba DCs**: editing existing files works for any Domain Admin, but creating GPOs or new files needs the built-in Administrator or SSH (the console then runs sysvolreset to set the Unix permissions).'],
      ['Settings report', 'A summary of every file in the GPO; on Windows DCs with SSH, the GPMC HTML report.'],
    ],
  },
  '/gpo/sysvol': {
    title: 'SYSVOL consistency',
    intro: 'Group Policy settings are files in each DC\'s SYSVOL share. Every DC must have the same copy, or clients get different policies depending on which DC they talk to.',
    sections: [
      ['Samba', '**Samba does not replicate SYSVOL.** A GPO edited on one Samba DC stays on that DC until it is copied. Check here after changing GPOs, and sync from the reference.'],
      ['Windows', 'Windows DCs replicate SYSVOL with DFS-R. Differences there mean DFS-R is unhealthy; fix DFS-R rather than copying files by hand (sync is disabled for Windows DCs).'],
      ['Statuses', '**In sync**: same version and files as the reference. **Missing**: the GPO folder does not exist on that DC. **Wrong version**: GPT.INI differs from the GPO\'s version in AD. **Files differ**: same version, different files. Click a status to see which files.'],
      ['Reference copy', 'The DC whose copy is treated as correct, normally the PDC emulator (where GPMC edits by default). Sync makes the targets identical to it; files that exist only on a target are removed.'],
      ['Compare file contents', 'Off: compares file names and sizes (fast). On: reads every file and compares checksums.'],
      ['Permissions', 'On Samba, new SYSVOL files only get correct Unix permissions when created by root. Syncing as the built-in Administrator works directly; otherwise the console needs SSH to the target DC to run sysvolreset. **Reset on DC** re-applies permissions to the whole SYSVOL of a DC (needed after joining a new Samba DC).'],
    ],
  },
  '/domain/overview': {
    title: 'Domain overview & FSMO roles',
    intro: 'Domain and forest details and the five operations-master (FSMO) roles.',
    sections: [
      ['FSMO roles', '**PDC emulator**: password changes, lockouts, time source. **RID master**: hands out ID pools for new objects. **Infrastructure master**: cross-domain references. **Schema master** and **Domain naming master**: forest-wide changes.'],
      ['Transfer', 'Moves a role to another online DC cleanly. Do this before taking the current holder offline (maintenance, decommissioning). The target DC must be reachable.'],
      ['Sign-in name suffixes', 'Extra names people can sign in with, on the same domain: with **ad.example.org** added, a user can sign in as name@ad.example.org as well as name@ the domain. The same DCs answer both. Pick the suffix when adding a user or in an onboarding macro ({upn_suffix}). Only sign-in names change; computers still join the domain by its own name. Changing the list is forest-wide and needs Enterprise Admin rights. Removing a suffix that accounts still use asks first, since those people could no longer sign in with it.'],
    ],
  },
  '/backup/snapshots': {
    title: 'Configuration snapshots',
    intro: 'A snapshot records the domain\'s configuration at one moment: OUs, users, groups and memberships, computers, contacts, permissions, GPOs with their files and links, DNS, password policies and sites.',
    sections: [
      ['Compare', 'Shows what was deleted, changed or added since the snapshot (or between two snapshots). Click a row for the attribute-by-attribute details.'],
      ['Restore', 'Builds a plan of what to put back; untick anything you want to keep as it is now. Deleted objects come back from Deleted Objects with their original SID when possible; otherwise they are recreated (new SID, users get a new password that must be changed). Objects created after the snapshot are only deleted if you tick them.'],
      ['Not included', '**Passwords** (AD never reveals them over LDAP), LAPS passwords and BitLocker keys. For a complete recovery including passwords, use DC backups.'],
      ['Files', 'Snapshots are encrypted in the console\'s data volume. Download gives a plain .json.gz you can keep elsewhere or upload into another console, for example to rebuild a lab from production\'s structure.'],
    ],
  },
  '/backup/dc': {
    title: 'DC backups',
    intro: 'Full database backups of a Samba DC (samba-tool domain backup offline, over SSH): every object, password hash and key. They are what you restore when all DCs are gone.',
    sections: [
      ['Security', 'A DC backup is as sensitive as the domain itself. It is encrypted at rest (AES-256-GCM with a key from APP_SECRET_KEY); downloads are decrypted, so store them encrypted and with restricted access.'],
      ['Schedule', 'Daily at the chosen UTC time; keeps the newest N scheduled backups. Optionally also takes a daily configuration snapshot through the service account.'],
      ['Restore', 'samba-tool domain backup restore on a fresh host creates a new DC for the domain. It is disaster recovery, not an undo: use snapshots to undo changes.'],
    ],
  },
  '/domain/roles': {
    title: 'Role migration',
    intro: 'Moves the five operations master (FSMO) roles, plus the two DNS-partition roles, to another domain controller.',
    sections: [
      ['When', 'Before taking the current holder down for maintenance, when retiring it, or when it has died and you need the roles back.'],
      ['Transfer vs seize', '**Transfer** (both DCs online): the old holder hands the roles over cleanly. **Seize** (old holder dead): the new DC takes the roles without asking. A DC whose roles were seized must never be reconnected; rebuild it instead. The console refuses to seize from a DC that still answers.'],
      ['Pre-flight checks', 'Target reachable and writable, current holder online/offline as expected, target replicating cleanly and recently for the partitions the roles live in, clocks within Kerberos limits, global catalog, and (Samba, PDC role) whether the target has the current Group Policy files.'],
      ['After a move', 'Each role is verified on the target. Then: make the new PDC emulator the authoritative time source, update DNS server settings in DHCP and applications that pointed at the old DC, and on Samba sync SYSVOL from the new PDC.'],
      ['Remove a dead DC', 'Cleans up everything a dead DC left in AD (server and NTDS objects, computer account, DNS records, connections). Samba only, via samba-tool on a healthy DC with SSH. Move its roles away first.'],
    ],
  },
  '/domain/password-policy': {
    title: 'Password policies',
    intro: 'The default domain password and lockout policy, plus fine-grained policies (PSOs) for specific users or groups.',
    sections: [
      ['Default policy', 'Applies to every account without a PSO. Lockout threshold 0 means accounts never lock.'],
      ['Fine-grained policies', 'Apply to users or global groups. When several apply, the lowest precedence number wins. Useful for stricter rules on admins or service accounts.'],
    ],
  },
  '/domain/sites': {
    title: 'Sites & subnets',
    intro: 'Sites tell clients which DC is closest and control replication between locations.',
    sections: [['Subnets', 'Map IP ranges to sites. A client whose subnet is not listed may authenticate against a far-away DC.']],
  },
  '/domain/trusts': { title: 'Trusts', intro: 'Trust relationships with other domains and forests: direction, type and whether they are transitive.', sections: [] },
  '/dns': {
    title: 'DNS',
    intro: 'AD-integrated DNS zones and records (stored in AD and replicated with it).',
    sections: [['Changes', `Records are read over LDAP. Adding or deleting records and zones uses samba-tool / DnsServer on the DC. ${SSH_NOTE}`]],
  },
  '/dcs': {
    title: 'Domain controllers',
    intro: 'Health and remote management of each DC.',
    sections: [
      ['Columns', '**Status** is an LDAP check from this console. **Highest USN** is the DC\'s local change counter; it is not comparable between DCs. **GC** marks global catalog servers.'],
      ['Connect', 'Switches your session to that DC (useful to check what one DC sees).'],
      ['Test SSH', 'Checks DNS, the SSH port, the handshake and host key, sign-in, sudo and the tools needed, and says what to fix at the first failing step.'],
      ['Configuration files', `Edit smb.conf and other allowed files. smb.conf is validated with testparm before saving, a backup is kept, and Samba reloads. ${SSH_NOTE}`],
      ['Services / Console', `Start, stop or restart the directory services, or run commands (samba-tool runs as you). ${SSH_NOTE}`],
    ],
  },
  '/replication/status': {
    title: 'Replication status',
    intro: 'Whether every DC is receiving changes from its partners. Read live from each DC over LDAP (no SSH needed).',
    sections: [
      ['Paths', 'Each row is one direction: "DC1 ← receives from ← DC2". A path carries several partitions: the domain, configuration, schema and DNS zones. Expand a row to see each one.'],
      ['Statuses', '**Healthy**: replicated recently. **Not yet replicated**: normal for a newly added DC. **Behind**: older than expected for the site link. **Stale**: nothing for over a day. **Failing**: the last attempts returned an error (see "What to check"). **Unknown**: that DC could not be read.'],
      ['Test replication', 'Writes a timestamp to a small object (CN=ADAC Replication Canary,CN=System) on the DC you are connected to and measures how long it takes to reach the others. The object is safe to delete.'],
      ['Replicate now', `Pulls one partition from a partner immediately. ${SSH_NOTE}`],
    ],
  },
  '/replication/topology': {
    title: 'Replication topology & settings',
    intro: 'How replication is wired: sites, site links, per-DC options and connection objects.',
    sections: [
      ['Site links', '**Cost**: lower is preferred. **Interval**: how often sites replicate (minutes, multiple of 15). **Change notification**: replicate between sites as soon as something changes, like inside a site.'],
      ['DC options', '**Global catalog**: hosts a partial copy of every domain. **Inbound/outbound replication disabled**: stops this DC receiving/sending changes (repadmin /options); use only for maintenance and turn it back on.'],
      ['Connection objects', 'Who a DC pulls from. "KCC (automatic)" ones are managed by the Knowledge Consistency Checker and may be recreated.'],
      ['Run KCC', `Recalculates the DC's connections now instead of waiting for the next cycle. ${SSH_NOTE}`],
    ],
  },
  '/replication/sysvol': {
    title: 'Replication · SYSVOL replication',
    intro: 'Samba replicates the directory between DCs by itself, but not SYSVOL (GPO files and logon scripts). This sets up replication on the DCs themselves and shows whether it works.',
    sections: [
      ['How it works', 'The **PDC emulator** holds the master copy. Every other Samba DC runs `/usr/local/sbin/adac-sysvol-pull` from a systemd timer or cron: an rsync over SSH from the PDC, then `samba-tool ntacl sysvolreset` if anything changed (tried again on every run until it works). It keeps running when the console is down.'],
      ['Security', 'Each DC has its own SSH key in `/var/lib/samba/adac-sysvol`. The PDC accepts it as root, but only for a read-only rsync of SYSVOL (forced command `/usr/local/sbin/adac-sysvol-serve`). Removing replication from a DC also withdraws its key.'],
      ['Editing GPOs', 'Edit GPOs on the PDC emulator (GPMC does by default). Changes the console makes while signed in to another DC are copied to the PDC immediately, so the next pull doesn\'t undo them.'],
      ['Status', '**Replicating**: the last run succeeded within three intervals. **Stalled**: the timer stopped running. **Failing**: the last pull or permission reset failed (see Last log). **Not verified**: the files are copied, but it isn\'t confirmed that their permissions were applied; choose **Run now**. If the PDC role moves, choose **Follow the new PDC**.'],
      ['Test', 'Checks one DC for real: whether its disk can store Samba\'s ACLs, whether Samba can write one, the permissions of its SYSVOL files, the replication job, its files against the PDC\'s (by checksum), and opening SYSVOL over the network. Only temporary files are written, and removed again.'],
      ['Windows DCs', 'They replicate SYSVOL with DFS-R and aren\'t touched.'],
    ],
  },
  '/replication/add-dc': {
    title: 'Replication · Add a domain controller',
    intro: 'Turns a Linux server into an additional Samba DC: one-time setup over SSH, after which it replicates with the other DCs by itself.',
    sections: [
      ['In a Docker container', 'For a Linux host with Docker Engine. The console signs in to the host over SSH once, builds an image with Samba and starts an empty container; or it gives you a compose file. The container uses the host\'s network and one of its addresses, and SSH into it answers on its own port. After that it joins like any other server. It can\'t run on Docker Desktop, because nothing outside could reach it.'],
      ['Checks first', '**Check the server** changes nothing. It checks SSH and root, the host name (becomes the DC name; must not exist in AD yet), that it isn\'t already a DC, Samba, free DC ports, reachability of the join DC, clock skew (Kerberos allows 5 min), and that you are a Domain Admin.'],
      ['Host key', 'Confirm the server\'s SSH key fingerprint before starting. The console pins it, as for any DC.'],
      ['What it does', 'Installs Samba if needed (apt) → stops the file-server services → backs up smb.conf, krb5.conf, resolv.conf (`*.adac-<time>`) → `samba-tool domain join <domain> DC` as you → Kerberos and DNS → starts Samba → adds the DC to the console → SYSVOL replication (first copy from the PDC) → `samba-tool drs showrepl`.'],
      ['Afterwards', 'Run **Test replication** on Replication > Status to prove changes reach it, and check Group Policy > SYSVOL consistency. A brand-new DC can show "not yet replicated" for a few minutes while the KCC builds its connections.'],
      ['Removing a DC', 'Domain controllers > bin icon. It checks roles, GCs and access, demotes an online DC on the server (or cleans up a dead one from another DC), and removes its DNS records, SYSVOL replication key, leftover objects and console entry.'],
      ['Reusing a name', 'If a DC with the same name was removed in the last ~10 hours, the other DCs may still hold Kerberos tickets for the old one and can\'t pull from the new one until those expire. Restart Samba on them (`systemctl restart samba-ad-dc`) or use another name.'],
    ],
  },
  '/replication/logs': {
    title: 'Replication logs',
    intro: 'Errors and actions related to replication.',
    sections: [
      ['Current replication errors', 'Paths that are failing right now. Click one for the full error and what to check.'],
      ['Console actions', 'Replicate now, KCC runs, option changes and tests made in this console. Click an entry to see its details and, for failures, the full error.'],
      ['Domain controller log', `The DC's own replication log lines and current showrepl output. ${SSH_NOTE}`],
    ],
  },
  '/explorer': {
    title: 'Directory explorer',
    intro: 'The raw directory, like ADSI Edit: every naming context and object, with LDAP filter search. Changes here bypass the usual safety checks; prefer the dedicated pages where they exist.',
    sections: [],
  },
  '/audit': {
    title: 'Audit log',
    intro: 'Every change made through this console: who, what, which DC and the result. Exportable to CSV.',
    sections: [['Local users', 'Actions by local console users (via the service account) are recorded under their own name with "via service account".']],
  },
  '/settings/dcs': {
    title: 'Settings · Domain controllers',
    intro: 'The DCs this console talks to, and how.',
    sections: [
      ['LDAP', '**LDAPS (636)** or **StartTLS (389)**: one of them is required for password changes. **Verify DC certificate**: check the DC\'s certificate against the CA you paste. **Default DC**: where people sign in unless they choose otherwise.'],
      ['Group Policy files (SYSVOL) access', '**Automatic**: SMB (port 445) as the signed-in user, SSH as a fallback. **SMB only** / **SSH only** force one method.'],
      ['SSH', 'Used for smb.conf, services, DNS writes, replicate now/KCC, logs and the console. Root or a user with passwordless sudo. The DC\'s host key is pinned on first use; reset it if the DC is rebuilt. **Test SSH** checks every step with the values in the form.'],
    ],
  },
  '/settings/service-account': {
    title: 'Settings · Service account',
    intro: 'Optional. Lets local console users (helpdesk, read-only) manage AD without their own admin accounts: their actions run as this account and are audited under their own names. AD users always act as themselves.',
    sections: [['Least privilege', 'Delegate only what the helpdesk needs (e.g. reset passwords in specific OUs) instead of using a Domain Admin.']],
  },
  '/settings/local-users': {
    title: 'Settings · Local users',
    intro: 'Accounts that exist only in this console. They sign in with "Sign-in options > Local account".',
    sections: [['Roles', '**Admin**: can change console settings. **Operator**: manages AD through the service account. **Read-only**: can browse only.']],
  },
  '/settings/access': {
    title: 'Settings · Sign-in',
    intro: 'Where people sign in and who may sign in.',
    sections: [
      ['Two-step sign-in', 'Everyone turns it on for themselves from the account menu at the top right, unless you make it **required**. It works with any authenticator app. If someone loses their phone, a recovery code gets them in, or you remove it here with **Lost phone**. If nobody can get in any more, run `docker exec -it ad-admin-center python -m app.totp reset NAME` on the Docker host.'],
      ['Default domain controller', 'Used when nobody chooses. If it is down, other DCs of the same domain are tried.'],
      ['Choice on the sign-in page', 'Under "Sign-in options", always visible, or hidden. A browser remembers the last DC it signed in to. Typing user@domain or DOMAIN\\user sends the sign-in to that domain automatically (if enabled).'],
      ['Who can sign in', 'Domain Admins, Enterprise Admins and Administrators always can. Add delegated admin groups here; AD permissions still decide what each person can change.'],
    ],
  },
  '/settings/roles': {
    title: 'Settings · Roles',
    intro: 'What local and single sign-on users may change. Everyone with a role can browse; permissions control every change, checked on the server for each request.',
    sections: [
      ['Who it applies to', 'Local and SSO users act through the service account, so the console enforces their role. People signed in with their own AD account are governed by AD permissions instead.'],
      ['Built-in roles', '**Admin**: everything (fixed). **Operator** and **Read-only** can be adjusted. Create custom roles such as Helpdesk (reset passwords, unlock, group members, run macros).'],
      ['Safe by default', 'Actions not covered by a permission need "Manage console settings". Sensitive reads (LAPS passwords, DC config files, backup downloads) need their own permission.'],
      ['Assigning', 'Local users: pick the role on the user. SSO: map provider groups to roles in Single sign-on.'],
    ],
  },
  '/settings/sso': {
    title: 'Settings · Single sign-on',
    intro: 'Let people sign in with an OpenID Connect provider such as authentik, Keycloak, Entra ID or Okta.',
    sections: [
      ['How it works', 'Authorization Code flow with PKCE. The console checks the ID token\'s signature (provider keys), issuer, audience, expiry and nonce.'],
      ['Roles', 'Mapped from the groups claim: Admin (settings + AD), Operator (AD), Read-only (browse). People in none of the groups are refused unless you allow read-only for everyone.'],
      ['AD changes', 'The provider does not hand over AD passwords, so SSO users act in AD through the service account. The console\'s audit log records the person ("oidc:name"); AD itself shows the service account. Sign in with an AD password when a change must be made as yourself.'],
      ['authentik', 'Create an OAuth2/OpenID Provider (confidential), paste the redirect URI shown here, add the "groups" scope mapping, and use the provider\'s Issuer URL, client ID and secret here. Then create an Application for it.'],
      ['Break-glass', '"Show only the SSO button" still leaves "Use a password instead" on the sign-in page, so AD and local accounts work if the provider is down.'],
    ],
  },
  '/settings/google': {
    title: 'Settings · Google',
    intro: 'Connect Google Workspace through a service account.',
    sections: [
      ['How it signs in', 'A service account acts for one Google administrator, limited to the scopes shown. Give that administrator as few rights as possible: the User Management Admin role is enough, and keeps super administrators out of reach.'],
      ['It says not allowed', 'After adding the client ID in the Admin console it can take minutes, sometimes up to a day, before Google accepts it. All the scopes have to be there.'],
      ['Who can use it', 'Roles with **Manage Google accounts** (Settings > Roles), and administrators who sign in with their AD account.'],
    ],
  },
  '/settings/stalwart': {
    title: 'Settings · Mail server',
    intro: 'Connect your Stalwart mail server, and let it use AD.',
    sections: [
      ['The key', 'The console makes itself an account on the mail server, directory-admin-center, that can manage ordinary accounts. It can\'t change administrators or read mail. The administrator password you type is not stored.'],
      ['Linking to AD', 'The mail server then checks every password against AD. The passwords it kept itself stop working, so someone from AD becomes its administrator first. The console proves that this person can sign in, and puts everything back if not.'],
      ['Before you link', 'Every mailbox needs an AD user with exactly that address in the Email field, otherwise its owner can\'t sign in any more.'],
      ['Must change password', 'Someone who has to change their AD password first (a new user, usually) can\'t sign in to email until they did, for example in Windows.'],
    ],
  },
  '/settings/microsoft': {
    title: 'Settings · Microsoft 365',
    intro: 'Connect your Microsoft 365 tenant through an app you register in Entra.',
    sections: [
      ['Certificate or secret', 'With a **certificate** the private key never leaves this console, and you only upload the public part. A **client secret** is simpler, but it\'s a password that expires without warning.'],
      ['Renewing the certificate', 'The console warns 30 days ahead. Create a new one, upload it in Entra, and press **Check the connection**: the old one stays in use until Microsoft accepts the new one.'],
      ['Permissions', 'Give the app only what you use. Resetting passwords also needs the **User Administrator** role on the app. Microsoft protects administrator accounts from it.'],
      ['Who can use it', 'Roles with **Manage Microsoft 365 accounts** (Settings > Roles), and administrators who sign in with their AD account.'],
    ],
  },
  '/settings/dns': {
    title: 'Settings · DNS',
    intro: 'The DNS servers the container of this software uses for every lookup.',
    sections: [
      ['Which to enter', 'Usually the IP addresses of your domain controllers: they know every name in AD and pass other questions on. The servers are asked in order, and the next one is only tried when one doesn\'t answer at all.'],
      ['Test and Save', '**Test** asks each server for the names the console needs, and changes nothing. **Save** runs the same test first and warns you if a DC can\'t be found.'],
      ['Docker\'s DNS', 'With **Ask Docker\'s DNS if none of these answers**, the console can still look things up when your DNS servers are down.'],
    ],
  },
  '/settings/alerts': {
    title: 'Settings · Alerts & email',
    intro: 'What the console watches in the background, and who hears about it.',
    sections: [
      ['Bell and email', 'Each alert can go to the bell in the header, by email, or both. Dismissing something in the bell hides it for you only.'],
      ['Problems and events', 'A problem, like a DC that doesn\'t answer, stays open until it\'s over and is then marked as resolved. Events that follow each other within 15 minutes become one entry.'],
      ['Custom alerts', 'Look for your own text in console actions, AD changes or a Samba DC\'s log. **What would it have caught?** tries the text on recent entries. AD doesn\'t record who made a change, so only console actions come with a name.'],
      ['Email', 'The first alert goes out right away. What follows waits and is sent together, so a big problem doesn\'t fill your inbox.'],
      ['Service account', 'Needed to see inside AD when nobody is signed in: lockouts, group changes, new users and replication.'],
    ],
  },
  '/settings/reset': {
    title: 'Settings · Reset',
    intro: 'Clear what this software stores, or start over. Your AD and domain controllers are never touched.',
    sections: [
      ['Clear stored data', 'Removes one kind of data and leaves the rest. Clearing the audit log leaves one line that says who did it.'],
      ['Factory reset', 'Erases everything stored here, including DC entries, passwords, CA keys and backups, and makes a new HTTPS certificate. You then sign in as admin / admin, like after the first install.'],
      ['Docker settings', 'DCs and the administrator set through AD_DCS and LOCAL_ADMIN_USER come back after a reset, because they\'re part of the container, not of the stored data.'],
    ],
  },
  '/settings/certificate': {
    title: 'Settings · Certificate',
    intro: 'The HTTPS certificate of this console.',
    sections: [
      ['Upload a certificate and key', 'A ready-made certificate and key (PEM/DER or PFX) with its chain. Replace it before it expires.'],
      ['Use a CA', 'Import your root CA and intermediate CA, or create them with the wizard. The console then issues and renews its own certificate. The CAs are shared with the Certificates page.'],
      ['Names on the certificate', 'Every host name or IP people use to reach the console. Browsers reject names that are not listed.'],
      ['Applying', 'Changes apply to new connections immediately, without a restart. The previous certificate is kept as a backup.'],
    ],
  },
};
HELP['/settings'] = HELP['/settings/dcs'];
HELP['/replication'] = HELP['/replication/status'];
HELP['/macros'] = HELP['/macros/onboard'];
HELP['/domain'] = HELP['/domain/overview'];

export function helpFor(pathname: string): HelpEntry | null {
  const keys = Object.keys(HELP).filter((k) => (k === '/' ? pathname === '/' : pathname === k || pathname.startsWith(`${k}/`)));
  keys.sort((a, b) => b.length - a.length);
  return keys.length ? HELP[keys[0]] : null;
}
