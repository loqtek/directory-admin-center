import React, { useState } from 'react';
import { Badge, Button, Text, tokens } from '@fluentui/react-components';
import { CopyRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Mono, useUi } from './common.tsx';
import { copyText } from '../util.ts';
import type { SshConfig } from '../types.ts';

/** How the console gets root on a Samba DC: signs in as root, full passwordless sudo, or only the limited helper. */
export type Privilege = 'root' | 'sudo' | 'helper';

export function privilegeOf(ssh: Partial<SshConfig>): Privilege {
  if (ssh.privilege === 'root' || ssh.privilege === 'sudo' || ssh.privilege === 'helper') return ssh.privilege;
  return ssh.sudo ? 'sudo' : 'root';
}

type Need = 'user' | 'helper' | 'root';

// What each Samba feature needs from the SSH account. Keep in step with privhelper.py and the require_root() calls.
const SAMBA: [string, Need, string][] = [
  ['Replication status, Replicate now, KCC', 'user', 'samba-tool runs as you, with your AD password'],
  ['DNS records and zones', 'user', 'samba-tool runs as you'],
  ['Creating and deleting GPOs', 'user', 'samba-tool runs as you; SYSVOL permissions are then reset through the helper'],
  ['Console tab', 'user', 'Commands run as the SSH account; samba-tool as you'],
  ['smb.conf and other config files', 'helper', 'smb.conf, krb5.conf, hosts and resolv.conf, with a backup. Through the helper, new settings that would run programs as root are refused'],
  ['Starting, stopping and restarting services', 'helper', 'Samba, Winbind, DNS and time services only'],
  ['DC logs and Live hits', 'helper', 'Follows Samba, systemd and SSH logs'],
  ['Recording sign-ins', 'helper', 'Changes smb.conf and restarts Samba'],
  ['Installing an LDAPS certificate', 'helper', 'Replaces the TLS files, restarts Samba, puts the old ones back if it fails'],
  ['SYSVOL permission resets, replication status and Run now', 'helper', 'samba-tool ntacl sysvolreset and the pull job'],
  ['Adding and removing domain controllers', 'root', 'Installs packages and changes system files'],
  ['Setting up or testing SYSVOL replication', 'root', 'Installs the pull job and SSH keys on the DC and the PDC'],
  ['DC backups', 'root', 'Reads the whole AD database, password hashes included'],
  ['Group Policy files over SSH (when SMB is off)', 'root', 'The files belong to root; SMB access as you needs nothing'],
];

const LEVEL: Record<Privilege, Need[]> = { root: ['user', 'helper', 'root'], sudo: ['user', 'helper', 'root'], helper: ['user', 'helper'] };
const NEED_LABEL: Record<Need, string> = { user: 'Any account', helper: 'Helper, sudo or root', root: 'Root or full sudo' };

/** Per-feature table: what a Samba DC's SSH account needs, and whether the chosen level covers it. */
export function SambaNeeds({ privilege }: { privilege: Privilege }) {
  return (
    <DataTable compact rows={SAMBA.map(([feature, need, note]) => ({ feature, need, note }))} getKey={(r) => r.feature} pageSize={50}
      columns={[
        { key: 'feature', label: 'Feature', render: (r) => <span>{r.feature}<Text size={200} block style={{ color: tokens.colorNeutralForeground3 }}>{r.note}</Text></span> },
        { key: 'need', label: 'Needs', render: (r) => NEED_LABEL[r.need] },
        { key: 'ok', label: 'With this account', render: (r) => (LEVEL[privilege].includes(r.need)
          ? <Badge appearance="tint" color="success">Works</Badge> : <Badge appearance="tint" color="warning">Needs root</Badge>) },
      ]} />
  );
}

/** The script that sets up the limited account and helper on a Samba DC, fetched from the console. */
export function HelperSetup({ username }: { username?: string }) {
  const user = /^[a-z_][a-z0-9_-]{0,31}$/.test(username || '') && username !== 'root' ? username! : 'adac';
  const [script, setScript] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const { notify } = useUi();
  const load = async () => {
    try { setScript((await api.get<{ script: string }>('/api/settings/dcs/helper-script', { user })).script); setError(null); } catch (e) { setError(e); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <Text size={200}>
        Run this once as root on the DC. It creates the account <code>{user}</code> if needed, installs <code>/usr/local/sbin/adac-helper</code>,
        and allows {user} to run only that with sudo. Then give {user} an SSH key or password, enter it above and choose Test SSH.
      </Text>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button size="small" onClick={load}>{script ? 'Reload the setup script' : 'Show the setup script'}</Button>
        {script && <Button size="small" icon={<CopyRegular />} onClick={async () => { if (await copyText(script)) notify.success('Copied'); }}>Copy</Button>}
      </div>
      <ErrorBar error={error} />
      {script && <Mono maxHeight={260}>{script}</Mono>}
    </div>
  );
}

// ------------------------------------------------------------------ Windows DCs
const WINDOWS: [string, string][] = [
  ['Signing in over SSH', 'Domain controllers limit who may sign in to them (Default Domain Controllers Policy). If Test SSH fails for this account, allow its group there, and add it to AllowGroups in C:\\ProgramData\\ssh\\sshd_config if you use that'],
  ['Replication status (repadmin /showrepl)', 'Any domain account'],
  ['DNS records and zones', 'DnsAdmins'],
  ['Group Policy: create, edit, link', 'Group Policy Creator Owners (creates GPOs it then owns), plus edit rights on existing GPOs and link rights on OUs, delegated in GPMC'],
  ['Event logs (Live activity)', 'Event Log Readers'],
  ['Starting and stopping services', 'Server Operators. That group can take over the DC, so only add it if you need this'],
  ['Replicate now and KCC', 'Domain Admins (or the replication rights on each naming context)'],
  ['Console tab', 'Runs as the SSH account, with its own rights'],
];

const WIN_SCRIPT = `# Directory Admin Center: a delegated account for Windows DCs. Run in an elevated PowerShell on a DC (or with RSAT).
$name = 'svc-adac'                       # the account the console signs in with over SSH
$pw = Read-Host -AsSecureString "Password for $name"
if (-not (Get-ADUser -Filter "SamAccountName -eq '$name'")) {
  New-ADUser -Name $name -SamAccountName $name -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true \`
    -Description 'Directory Admin Center over SSH (delegated, not a Domain Admin)'
}
Add-ADGroupMember -Identity 'DnsAdmins' -Members $name
Add-ADGroupMember -Identity 'Group Policy Creator Owners' -Members $name
Add-ADGroupMember -Identity 'Event Log Readers' -Members $name
# Only if the console should start and stop services on DCs (Server Operators can take over a DC):
# Add-ADGroupMember -Identity 'Server Operators' -Members $name
# Existing GPOs: in GPMC > Delegation, give $name "Edit settings" on the GPOs it should manage.
`;

export function WindowsNeeds() {
  const { notify } = useUi();
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <DataTable compact rows={WINDOWS.map(([feature, need]) => ({ feature, need }))} getKey={(r) => r.feature} pageSize={50}
        columns={[{ key: 'feature', label: 'Feature' }, { key: 'need', label: 'The account needs' }]} />
      <Text size={200}>
        Windows has no equivalent of the Samba helper over SSH (its fine-grained remote admin, JEA, works over WinRM only), so a delegated
        account covers most features but not all. This creates one; read it before running it:
      </Text>
      <div><Button size="small" icon={<CopyRegular />} onClick={async () => { if (await copyText(WIN_SCRIPT)) notify.success('Copied'); }}>Copy the PowerShell script</Button></div>
      <Mono maxHeight={220}>{WIN_SCRIPT}</Mono>
    </div>
  );
}
