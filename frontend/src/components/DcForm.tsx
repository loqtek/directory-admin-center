import React from 'react';
import { Checkbox, Field, Radio, RadioGroup, Switch, Textarea, Text, tokens } from '@fluentui/react-components';
import { Section, TextField } from './common.tsx';
import { HelperSetup, SambaNeeds, WindowsNeeds, privilegeOf } from './SshAccess.tsx';
import type { Privilege } from './SshAccess.tsx';
import type { DcConfig, SshConfig } from '../types.ts';

/** A DC entry being edited: a new one has no id yet, and saved secrets come back empty. */
export type DcDraft = Omit<Partial<DcConfig>, 'ssh'> & { ssh?: Partial<SshConfig> };

export const EMPTY_DC: DcDraft & { ssh: Partial<SshConfig> } = {
  name: '', domain: '', host: '', port: 636, use_ssl: true, start_tls: false, verify_tls: false, ca_cert: '',
  type: 'samba', default: false, enabled: true, sysvol_access: 'auto',
  ssh: { enabled: false, host: '', port: 22, username: 'root', auth: 'password', password: '', private_key: '', passphrase: '', sudo: false, smb_conf_path: '/etc/samba/smb.conf', sysvol_path: '', extra_files: ['/etc/krb5.conf', '/etc/hosts', '/etc/resolv.conf'] },
};

// Step-by-step result of an SSH diagnosis (/api/settings/dcs/ssh-test or /api/dcs/{id}/ssh-test).
export interface SshTestStep {
  name: string;
  ok: boolean;
  warning?: boolean;
  detail: string;
  hint?: string;
}

export interface SshTest {
  ok: boolean;
  host: string;
  port: number;
  steps: SshTestStep[];
}

export function SshTestResult({ result }: { result: SshTest | null | undefined }) {
  const ref = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => { if (result) ref.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); }, [result]);
  if (!result) return null;
  return (
    <div ref={ref} style={{ display: 'flex', flexDirection: 'column', gap: 6, border: `1px solid ${tokens.colorNeutralStroke2}`, borderRadius: 4, padding: 12 }}>
      <Text weight="semibold">{result.ok ? '✅ SSH works' : '❌ SSH test failed'} <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>({result.host}:{result.port})</Text></Text>
      {result.steps.map((s, i) => (
        <div key={i} style={{ display: 'grid', gridTemplateColumns: '22px 170px 1fr', gap: 8, alignItems: 'start' }}>
          <span>{s.ok ? (s.warning ? '⚠️' : '✔️') : '❌'}</span>
          <Text weight="semibold" size={200}>{s.name}</Text>
          <div>
            <Text size={200} style={{ wordBreak: 'break-word' }}>{s.detail}</Text>
            {s.hint && <div style={{ fontSize: 12, marginTop: 2, color: s.ok ? tokens.colorNeutralForeground3 : tokens.colorPaletteRedForeground1 }}>→ {s.hint}</div>}
          </div>
        </div>
      ))}
    </div>
  );
}

export default function DcForm({ value, onChange, showSsh = true }: { value: DcDraft; onChange: (v: DcDraft) => void; showSsh?: boolean }) {
  const v = value;
  const set = <K extends keyof DcDraft>(k: K, val: DcDraft[K]) => onChange({ ...v, [k]: val });
  const ssh = v.ssh || EMPTY_DC.ssh;
  const setSsh = <K extends keyof SshConfig>(k: K, val: SshConfig[K]) => onChange({ ...v, ssh: { ...ssh, [k]: val } });
  const grid = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <Text weight="semibold">Directory (LDAP)</Text>
      <div style={grid}>
        <TextField label="Display name" value={v.name} onChange={(x) => set('name', x)} placeholder="DC1" />
        <TextField label="AD domain (DNS name)" required value={v.domain} onChange={(x) => set('domain', x)} placeholder="corp.example.com" />
        <TextField label="DC hostname or IP" required value={v.host} onChange={(x) => set('host', x)} placeholder="dc1.corp.example.com" />
        <TextField label="Port" type="number" value={v.port} onChange={(x) => set('port', +x)} />
      </div>
      <Field label="DC platform">
        <RadioGroup layout="horizontal" value={v.type} onChange={(_, d) => set('type', d.value as DcConfig['type'])}>
          <Radio value="samba" label="Samba AD (Linux)" />
          <Radio value="windows" label="Windows Server AD" />
        </RadioGroup>
      </Field>
      <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
        <Checkbox label="LDAPS (SSL/TLS)" checked={v.use_ssl} onChange={(_, d) => onChange({ ...v, use_ssl: !!d.checked, port: !!d.checked ? 636 : 389, start_tls: !!d.checked ? false : v.start_tls })} />
        <Checkbox label="StartTLS on 389" checked={v.start_tls} disabled={v.use_ssl} onChange={(_, d) => set('start_tls', !!d.checked)} />
        <Checkbox label="Verify DC certificate" checked={v.verify_tls} onChange={(_, d) => set('verify_tls', !!d.checked)} />
        <Checkbox label="Default DC" checked={!!v.default} onChange={(_, d) => set('default', !!d.checked)} />
        <Checkbox label="Enabled" checked={v.enabled !== false} onChange={(_, d) => set('enabled', !!d.checked)} />
      </div>
      {!v.use_ssl && !v.start_tls && (
        <Text size={200} style={{ color: tokens.colorPaletteRedForeground1 }}>Without TLS, sign-in and password changes will fail on most DCs (and credentials travel in clear text).</Text>
      )}
      {v.verify_tls && (
        <Field label="CA certificate (PEM)" hint="The CA that issued the DC's LDAPS certificate. Leave empty to use system CAs.">
          <Textarea value={v.ca_cert} onChange={(e) => set('ca_cert', e.target.value)} rows={4} style={{ fontFamily: 'monospace' }} />
        </Field>
      )}
      <Field label="Group Policy files (SYSVOL) access" hint="SMB uses the signed-in user's own credentials, like GPMC, and needs no SSH.">
        <RadioGroup value={v.sysvol_access || 'auto'} onChange={(_, d) => set('sysvol_access', d.value as DcConfig['sysvol_access'])}>
          <Radio value="auto" label="Automatic: SMB (port 445) as the signed-in user, SSH as fallback" />
          <Radio value="smb" label="SMB only" />
          <Radio value="ssh" label="SSH only" />
        </RadioGroup>
      </Field>
      {showSsh && (
        <>
          <Switch label="Enable SSH management (smb.conf, DNS writes, replication, services, console)" checked={!!ssh.enabled} onChange={(_, d) => setSsh('enabled', !!d.checked)} />
          {ssh.enabled && (
            <>
              <div style={grid}>
                <TextField label="SSH host" value={ssh.host} onChange={(x) => setSsh('host', x)} placeholder={v.host} />
                <TextField label="SSH port" type="number" value={ssh.port} onChange={(x) => setSsh('port', +x)} />
                <TextField label="SSH username" value={ssh.username} onChange={(x) => setSsh('username', x)} />
              </div>
              <Field label="Authentication">
                <RadioGroup layout="horizontal" value={ssh.auth} onChange={(_, d) => setSsh('auth', d.value as SshConfig['auth'])}>
                  <Radio value="password" label="Password" />
                  <Radio value="key" label="Private key" />
                </RadioGroup>
              </Field>
              {ssh.auth === 'password' ? (
                <TextField label="SSH password" type="password" value={ssh.password} onChange={(x) => setSsh('password', x)}
                  placeholder={ssh.has_password ? '•••••••• (saved — leave empty to keep)' : ''} />
              ) : (
                <>
                  <Field label="Private key (OpenSSH PEM)" hint={ssh.has_private_key ? 'A key is saved — leave empty to keep it' : 'ed25519, ecdsa or rsa'}>
                    <Textarea value={ssh.private_key} onChange={(e) => setSsh('private_key', e.target.value)} rows={4} style={{ fontFamily: 'monospace' }} />
                  </Field>
                  <TextField label="Key passphrase" type="password" value={ssh.passphrase} onChange={(x) => setSsh('passphrase', x)} />
                </>
              )}
              {v.type === 'samba' && (
                <Field label="How the console gets root on this DC">
                  <RadioGroup value={privilegeOf(ssh)} onChange={(_, d) => onChange({ ...v, ssh: { ...ssh, privilege: d.value as Privilege, sudo: d.value === 'sudo' } })}>
                    <Radio value="root" label="Signs in as root" />
                    <Radio value="sudo" label="Full sudo (requires NOPASSWD sudo for this user)" />
                    <Radio value="helper" label="Limited helper: an ordinary user that may only run the console's helper as root (least privilege)" />
                  </RadioGroup>
                </Field>
              )}
              <div style={grid}>
                {v.type === 'samba' && <TextField label="smb.conf path" value={ssh.smb_conf_path} onChange={(x) => setSsh('smb_conf_path', x)} />}
                <TextField label="SYSVOL Policies folder" value={ssh.sysvol_path} onChange={(x) => setSsh('sysvol_path', x)}
                  placeholder={v.type === 'windows' ? 'C:/Windows/SYSVOL/domain/Policies' : `/var/lib/samba/sysvol/${v.domain || '<domain>'}/Policies`} />
              </div>
              <Field label="Other editable config files (one path per line)">
                <Textarea rows={3} value={(ssh.extra_files || []).join('\n')} onChange={(e) => setSsh('extra_files', e.target.value.split('\n'))} style={{ fontFamily: 'monospace' }} />
              </Field>
              {ssh.host_key && <Text size={200}>Pinned host key: <code>{ssh.host_key.slice(0, 60)}…</code></Text>}
              <Section title="What this SSH account needs">
                {v.type === 'windows' ? <WindowsNeeds /> : (
                  <>
                    <SambaNeeds privilege={privilegeOf(ssh)} />
                    {privilegeOf(ssh) === 'helper' && <HelperSetup username={ssh.username} />}
                  </>
                )}
              </Section>
            </>
          )}
        </>
      )}
    </div>
  );
}

export function cleanDc(v: DcDraft): DcDraft {
  const out = { ...v, ssh: { ...v.ssh, extra_files: (v.ssh?.extra_files || []).map((x: string) => x.trim()).filter(Boolean) } };
  if (!out.name) out.name = (out.host || '').split('.')[0].toUpperCase();
  return out;
}
