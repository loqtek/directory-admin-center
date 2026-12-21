import React, { useEffect, useState } from 'react';
import { Route, Routes, useNavigate, useLocation } from 'react-router-dom';
import { Badge, Button, Card, CardHeader, Checkbox, Radio, RadioGroup, Spinner, Tab, TabList, Text, Textarea, Field } from '@fluentui/react-components';
import { AddRegular, DeleteRegular, SaveRegular, PlugConnectedRegular, KeyResetRegular, WindowConsoleRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Page, SelectField, SimpleDialog, TextField, useAsync, useUi } from '../components/common.tsx';
import DcForm, { EMPTY_DC, cleanDc, SshTestResult } from '../components/DcForm.tsx';
import type { DcDraft, SshTest } from '../components/DcForm.tsx';
import type { Role } from '../components/RolesSettings.tsx';
import type { DcConfig } from '../types.ts';
import TlsSettings from '../components/TlsSettings.tsx';
import OidcSettings from '../components/OidcSettings.tsx';
import AlertsSettings from '../components/AlertsSettings.tsx';
import { DnsSettings, ResetSettings } from '../components/SystemSettings.tsx';
import { TwoStepSettings } from '../components/TwoStep.tsx';
import { GoogleSettings, StalwartSettings } from '../components/MailSettings.tsx';
import M365Settings from '../components/M365Settings.tsx';
import RolesSettings from '../components/RolesSettings.tsx';
import { useAuth } from '../App.tsx';
import { fmtTs } from '../util.ts';

interface LdapTest {
  ldap: { ok: boolean; latency_ms?: number; dns_host?: string; default_nc?: string; error?: string };
  bind?: { ok: boolean; error?: string };
}

function DcEditor({ value, onClose, onSaved }: { value: DcDraft; onClose: () => void; onSaved: () => void }) {
  const [dc, setDc] = useState(value);
  const [test, setTest] = useState<LdapTest | null>(null);
  const [sshTest, setSshTest] = useState<SshTest | null>(null);
  const [busy, setBusy] = useState(false);
  const [sshBusy, setSshBusy] = useState(false);
  const { notify } = useUi();
  const runSsh = async () => {
    setSshBusy(true); setSshTest(null);
    try { setSshTest(await api.post<SshTest>('/api/settings/dcs/ssh-test', cleanDc(dc))); } catch (e) { notify.error(e); } finally { setSshBusy(false); }
  };
  const save = async () => {
    setBusy(true);
    try { await api.post('/api/settings/dcs', cleanDc(dc)); notify.success('Domain controller saved'); onSaved(); onClose(); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const runTest = async () => {
    setBusy(true);
    try { setTest(await api.post<LdapTest>('/api/settings/dcs/test', cleanDc(dc))); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open wide title={dc.id ? `Edit ${dc.name}` : 'Add domain controller'} onClose={onClose}
      actions={<><Button icon={<PlugConnectedRegular />} disabled={busy || !dc.host} onClick={runTest}>Test LDAP</Button>
        <Button icon={sshBusy ? <Spinner size="tiny" /> : <WindowConsoleRegular />} disabled={sshBusy || !dc.host || !dc.ssh?.enabled} onClick={runSsh}
          title={dc.ssh?.enabled ? 'Check SSH step by step with the values in this form' : 'Turn on SSH below first'}>{sshBusy ? 'Testing SSH…' : 'Test SSH'}</Button>
        <Button appearance="primary" icon={<SaveRegular />} disabled={busy || !dc.host || !dc.domain} onClick={save}>Save</Button><Button onClick={onClose}>Cancel</Button></>}>
      <DcForm value={dc} onChange={setDc} />
      {test && (
        <Info intent={test.ldap.ok && test.bind?.ok !== false ? 'success' : 'error'} title="Connection test">
          LDAP: {test.ldap.ok ? `OK (${test.ldap.latency_ms} ms) · ${test.ldap.dns_host} · ${test.ldap.default_nc}` : test.ldap.error}
          {test.bind && <div>Bind as you: {test.bind.ok ? 'OK' : test.bind.error}</div>}
        </Info>
      )}
      <SshTestResult result={sshTest} />
    </SimpleDialog>
  );
}

function DcSettings() {
  const { data, loading, error, reload } = useAsync(() => api.get<DcConfig[]>('/api/settings/dcs'), []);
  const [edit, setEdit] = useState<DcDraft | null>(null);
  const { notify, confirm } = useUi();
  const del = async (dc: DcConfig) => {
    if (!(await confirm({ title: 'Remove DC', message: `Remove ${dc.name} from this console? Nothing changes on the DC itself.`, danger: true }))) return;
    try { await api.del(`/api/settings/dcs/${dc.id}`); reload(); } catch (e) { notify.error(e); }
  };
  const resetKey = async (dc: DcConfig) => {
    if (!(await confirm({ title: 'Reset pinned SSH host key', message: 'The next SSH connection will trust and pin whatever key the server presents. Only do this if the DC was rebuilt or its SSH keys were rotated.' }))) return;
    try { await api.post(`/api/settings/dcs/${dc.id}/reset-host-key`); notify.success('Host key reset'); reload(); } catch (e) { notify.error(e); }
  };
  return (
    <>
      <div><Button appearance="primary" icon={<AddRegular />} onClick={() => setEdit({ ...EMPTY_DC, ssh: { ...EMPTY_DC.ssh } })}>Add domain controller</Button></div>
      <ErrorBar error={error} />
      <DataTable rows={data} loading={loading} getKey={(r) => r.id} onOpen={(r) => setEdit(JSON.parse(JSON.stringify(r)))}
        columns={[
          { key: 'name', label: 'Name', primary: true, render: (r) => <span>{r.name}{r.default && <Badge appearance="outline" style={{ marginLeft: 6 }}>Default</Badge>}{r.enabled === false && <Badge color="danger" style={{ marginLeft: 6 }}>Disabled</Badge>}</span> },
          { key: 'domain', label: 'Domain' }, { key: 'host', label: 'Host' },
          { key: 'ldap', label: 'LDAP', render: (r) => `${r.use_ssl ? 'LDAPS' : r.start_tls ? 'StartTLS' : 'Plain'}:${r.port}${r.verify_tls ? ' (verified)' : ''}` },
          { key: 'type', label: 'Platform', render: (r) => (r.type === 'windows' ? 'Windows' : 'Samba') },
          { key: 'ssh', label: 'SSH', render: (r) => (r.ssh.enabled ? <span style={{ wordBreak: 'break-all' }}>{`${r.ssh.username}@${r.ssh.host || r.host}:${r.ssh.port}`}{r.ssh.host_key && <Badge size="small" appearance="tint" color="success" style={{ marginLeft: 4 }}>key pinned</Badge>}</span> : '—') },
          { key: 'x', label: '', render: (r) => (
            <span style={{ display: 'inline-flex', whiteSpace: 'nowrap', marginLeft: 8 }}>
              {r.ssh.host_key && <Button size="small" appearance="subtle" icon={<KeyResetRegular />} title="Reset pinned host key" onClick={() => resetKey(r)} />}
              <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => del(r)} />
            </span>
          ) },
        ]} />
      {edit && <DcEditor value={edit} onClose={() => setEdit(null)} onSaved={reload} />}
    </>
  );
}

function ServiceAccount() {
  const { data, error, reload } = useAsync(() => api.get<{ username: string; has_password?: boolean }>('/api/settings/service-account'), []);
  const [u, setU] = useState('');
  const [p, setP] = useState('');
  const { notify } = useUi();
  useEffect(() => { if (data) setU(data.username); }, [data]);
  const save = async () => { try { await api.put('/api/settings/service-account', { username: u, password: p }); notify.success(u ? 'Service account verified and saved' : 'Service account removed'); setP(''); reload(); } catch (e) { notify.error(e); } };
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">Service account (optional)</Text>} />
      <Text>When set, <b>local users</b> of this console (see Local users) can manage AD: their actions run as this account and are recorded in the audit log under the local user's name. AD users always act as themselves.</Text>
      <Text size={200}>Delegate only the rights the service account needs (e.g. reset passwords and manage users in specific OUs). Credentials are encrypted at rest.</Text>
      <ErrorBar error={error} />
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12, maxWidth: 700 }}>
        <TextField label="Username (UPN or DOMAIN\user)" value={u} onChange={setU} />
        <TextField label="Password" type="password" value={p} onChange={setP} placeholder={data?.has_password ? '•••••••• (saved)' : ''} />
      </div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button appearance="primary" icon={<SaveRegular />} onClick={save}>Verify & save</Button>
        {data?.username && <Button onClick={() => { setU(''); setP(''); api.put('/api/settings/service-account', { username: '' }).then(reload); }}>Remove</Button>}
      </div>
    </Card>
  );
}

interface LocalUser {
  username: string;
  display_name: string;
  role: string;
  disabled: boolean;
  created?: number;
  password?: string;
  isNew?: boolean;
}

function LocalUsers() {
  const { data, loading, error, reload } = useAsync(() => api.get<LocalUser[]>('/api/settings/local-users'), []);
  const roles = useAsync(() => api.get<{ roles: Role[] }>('/api/settings/roles'), []);
  const roleName = (id: string) => (roles.data?.roles || []).find((r) => r.id === id)?.name || id;
  const [edit, setEdit] = useState<LocalUser | null>(null);
  const { notify, confirm } = useUi();
  const save = async () => { try { await api.post('/api/settings/local-users', edit); notify.success('Saved'); setEdit(null); reload(); } catch (e) { notify.error(e); } };
  const del = async (u: LocalUser) => { if (await confirm({ title: 'Delete local user', message: `Delete ${u.username}?`, danger: true })) { try { await api.del(`/api/settings/local-users/${encodeURIComponent(u.username)}`); reload(); } catch (e) { notify.error(e); } } };
  return (
    <>
      <Info>Local users sign in with “Sign-in options → Local account”. They act in AD through the service account; what they may change is set by their role (Settings &gt; Roles).</Info>
      <div><Button appearance="primary" icon={<AddRegular />} onClick={() => setEdit({ username: '', password: '', role: 'operator', display_name: '', disabled: false, isNew: true })}>Add local user</Button></div>
      <ErrorBar error={error} />
      <DataTable rows={data} loading={loading} getKey={(r) => r.username} onOpen={(r) => setEdit({ ...r, password: '', disabled: !!r.disabled })} empty="No local users"
        columns={[
          { key: 'username', label: 'Username', primary: true }, { key: 'display_name', label: 'Display name' }, { key: 'role', label: 'Role', render: (r) => roleName(r.role) },
          { key: 'disabled', label: 'Status', render: (r) => (r.disabled ? <Badge color="danger">Disabled</Badge> : <Badge color="success">Active</Badge>) },
          { key: 'created', label: 'Created', render: (r) => fmtTs(r.created) },
          { key: 'x', label: '', render: (r) => <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => del(r)} /> },
        ]} />
      {edit && (
        <SimpleDialog open title={edit.isNew ? 'Add local user' : `Edit ${edit.username}`} onClose={() => setEdit(null)} actions={<><Button appearance="primary" onClick={save}>Save</Button><Button onClick={() => setEdit(null)}>Cancel</Button></>}>
          <TextField label="Username" value={edit.username} onChange={(v) => setEdit({ ...edit, username: v })} disabled={!edit.isNew} />
          <TextField label="Display name" value={edit.display_name} onChange={(v) => setEdit({ ...edit, display_name: v })} />
          <TextField label={edit.isNew ? 'Password (min 10 characters)' : 'New password (leave empty to keep)'} type="password" value={edit.password} onChange={(v) => setEdit({ ...edit, password: v })} />
          <SelectField label="Role" value={edit.role} onChange={(v) => setEdit({ ...edit, role: v })} options={(roles.data?.roles || []).map((r) => ({ value: r.id, label: r.name }))} />
          <Checkbox label="Disabled" checked={edit.disabled} onChange={(_, d) => setEdit({ ...edit, disabled: !!d.checked })} />
        </SimpleDialog>
      )}
    </>
  );
}

interface Signin {
  default_dc_id: number | null;
  picker: string;
  route_by_upn: boolean;
}

function SigninDefaults() {
  const { data, error, reload } = useAsync(() => api.get<Signin & { dcs: DcConfig[] }>('/api/settings/signin'), []);
  const [v, setV] = useState<Signin | null>(null);
  const { notify } = useUi();
  useEffect(() => { if (data) setV({ default_dc_id: data.default_dc_id, picker: data.picker, route_by_upn: data.route_by_upn }); }, [data]);
  const save = async () => { try { await api.put('/api/settings/signin', v); notify.success('Sign-in settings saved'); reload(); } catch (e) { notify.error(e); } };
  if (!data || !v) return <ErrorBar error={error} />;
  const enabled = data.dcs.filter((d) => d.enabled !== false);
  const domains = [...new Set(enabled.map((d) => d.domain.toLowerCase()))];
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">Default domain controller</Text>}
        description="Where people sign in when they don't choose. If it's unreachable, other DCs of the same domain are tried." />
      <ErrorBar error={error} />
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12, maxWidth: 700 }}>
        <SelectField label="Sign in to" value={String(v.default_dc_id ?? '')} onChange={(x) => setV({ ...v, default_dc_id: +x })}
          options={enabled.map((d) => ({ value: String(d.id), label: `${d.domain} (${d.name} · ${d.host})` }))} />
        <Field label="Let people choose another domain controller on the sign-in page">
          <RadioGroup value={v.picker} onChange={(_, d) => setV({ ...v, picker: d.value })}>
            <Radio value="options" label="Yes, under “Sign-in options” (default)" />
            <Radio value="always" label="Yes, always show the choice on the sign-in form" />
            <Radio value="hidden" label="No, always use the default (and the user@domain rule below)" />
          </RadioGroup>
        </Field>
        {domains.length > 1 && (
          <Checkbox label="Send user@domain and DOMAIN\user sign-ins to that domain's DC automatically" checked={v.route_by_upn}
            onChange={(_, d) => setV({ ...v, route_by_upn: !!d.checked })} />
        )}
        <div><Button appearance="primary" icon={<SaveRegular />} onClick={save}>Save</Button></div>
      </div>
    </Card>
  );
}

function Access() {
  const { data, error, reload } = useAsync(() => api.get<{ extra_admin_groups: string[] }>('/api/settings/general'), []);
  const [groups, setGroups] = useState('');
  const { notify } = useUi();
  useEffect(() => { if (data) setGroups(data.extra_admin_groups.join('\n')); }, [data]);
  const save = async () => { try { await api.put('/api/settings/general', { extra_admin_groups: groups.split('\n') }); notify.success('Saved'); reload(); } catch (e) { notify.error(e); } };
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">Who can sign in with AD credentials</Text>} />
      <Text>Members (direct or nested) of Domain Admins, Enterprise Admins and BUILTIN\Administrators can always sign in. Add delegated admin groups below — AD permissions still decide what each person can actually change.</Text>
      <ErrorBar error={error} />
      <Field label="Additional groups (name or DN, one per line)">
        <Textarea rows={4} value={groups} onChange={(e) => setGroups(e.target.value)} style={{ maxWidth: 700 }} />
      </Field>
      <div><Button appearance="primary" icon={<SaveRegular />} onClick={save}>Save</Button></div>
    </Card>
  );
}

export default function Settings() {
  const { me } = useAuth();
  const nav = useNavigate();
  const loc = useLocation();
  const tab = loc.pathname.split('/')[2] || 'dcs';
  if (!(me.permissions || []).includes('settings.manage')) return <Page title="Settings"><Info intent="warning">Only administrators can change settings.</Info></Page>;
  return (
    <Page title="Settings">
      <TabList selectedValue={tab} onTabSelect={(_, d) => nav(`/settings/${d.value}`)} style={{ flexWrap: 'wrap' }}>
        <Tab value="dcs">Domain controllers</Tab>
        <Tab value="service-account">Service account</Tab>
        <Tab value="local-users">Local users</Tab>
        <Tab value="access">Sign-in</Tab>
        <Tab value="roles">Roles</Tab>
        <Tab value="sso">Single sign-on</Tab>
        <Tab value="microsoft">Microsoft 365</Tab>
        <Tab value="google">Google</Tab>
        <Tab value="stalwart">Mail server</Tab>
        <Tab value="certificate">Certificate</Tab>
        <Tab value="dns">DNS</Tab>
        <Tab value="alerts">Alerts &amp; email</Tab>
        <Tab value="reset">Reset</Tab>
      </TabList>
      <Routes>
        <Route path="roles" element={<RolesSettings />} />
        <Route path="sso" element={<OidcSettings />} />
        <Route path="microsoft" element={<M365Settings />} />
        <Route path="google" element={<GoogleSettings />} />
        <Route path="stalwart" element={<StalwartSettings />} />
        <Route path="dns" element={<DnsSettings />} />
        <Route path="alerts" element={<AlertsSettings />} />
        <Route path="reset" element={<ResetSettings />} />
        <Route path="certificate" element={<TlsSettings />} />
        <Route path="service-account" element={<ServiceAccount />} />
        <Route path="local-users" element={<LocalUsers />} />
        <Route path="access" element={<div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}><TwoStepSettings /><SigninDefaults /><Access /></div>} />
        <Route path="*" element={<DcSettings />} />
      </Routes>
    </Page>
  );
}
