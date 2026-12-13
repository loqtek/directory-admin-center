import React, { useEffect, useState } from 'react';
import { Route, Routes } from 'react-router-dom';
import { Badge, Button, Card, CardHeader, Checkbox, Text } from '@fluentui/react-components';
import { AddRegular, ArrowSyncRegular, DeleteRegular, SaveRegular, ArrowSwapRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import {
  DataTable, ErrorBar, Info, KeyValues, Loading, ObjectPicker, Page, SelectField, SimpleDialog, TextField, errorText, setUpnSuffixCache, useAsync, useUi,
} from '../components/common.tsx';
import type { UpnSuffixes } from '../components/common.tsx';
import { useAuth } from '../App.tsx';
import ObjectPanel from '../components/ObjectPanel.tsx';
import RoleMigration from './RoleMigration.tsx';
import { dnName, fmtDate } from '../util.ts';
import type { ApiError, DcConfig } from '../types.ts';

const ROLE_NAMES: Record<string, string> = { schema: 'Schema master', naming: 'Domain naming master', pdc: 'PDC emulator', rid: 'RID master', infrastructure: 'Infrastructure master', domaindns: 'DomainDnsZones master', forestdns: 'ForestDnsZones master' };

/** /api/domain/info */
export interface DomainInfo {
  domain: string;
  netbios: string;
  forest: string;
  base: string;
  domain_sid: string;
  domain_level: string;
  forest_level: string;
  dc_level: string;
  machine_account_quota: number;
  created: string;
  recycle_bin: boolean;
  connected_dc: string;
  fsmo: Record<string, { server?: string; owner_dn?: string }>;
  domain_controllers: { name: string; host: string; os: string }[];
  counts: Record<string, number>;
}

/** The domain's name plus its extra sign-in suffixes (UPN suffixes), with add and remove. */
function SuffixCard() {
  const { me } = useAuth();
  const can = (me.permissions || []).includes('domain.suffixes');
  const q = useAsync(() => api.get<UpnSuffixes>('/api/domain/upn-suffixes'), []);
  const [adding, setAdding] = useState<string | null>(null);
  const { notify, confirm } = useUi();
  const save = async (suffixes: string[], msg: string, force = false): Promise<boolean> => {
    try {
      const r = await api.put<UpnSuffixes>('/api/domain/upn-suffixes', { suffixes, force });
      setUpnSuffixCache(r); q.setData(r); notify.success(msg); return true;
    } catch (e) {
      if ((e as ApiError).status === 409 && !force && await confirm({ title: 'Remove it anyway?', message: errorText(e), danger: true, confirmLabel: 'Remove anyway' })) {
        return save(suffixes, msg, true);
      }
      notify.error(e); return false;
    }
  };
  const d = q.data;
  const rows = d ? d.all.map((s) => ({ suffix: s, primary: s === d.domain })) : [];
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">Sign-in name suffixes</Text>}
        description="People can sign in as name@suffix with any of these. Changing them is forest-wide and needs Enterprise Admin rights."
        action={can ? <Button size="small" icon={<AddRegular />} onClick={() => setAdding('')}>Add</Button> : undefined} />
      <ErrorBar error={q.error} />
      <DataTable compact getKey={(r) => r.suffix} rows={rows} loading={q.loading}
        columns={[
          { key: 'suffix', label: 'Suffix', render: (r) => <span>{r.suffix}{r.primary && <Badge appearance="outline" style={{ marginLeft: 6 }}>Domain</Badge>}</span> },
          { key: 'x', label: '', render: (r) => (can && !r.primary && d ? <Button size="small" appearance="subtle" icon={<DeleteRegular />} aria-label={`Remove ${r.suffix}`}
            onClick={async () => { if (await confirm({ title: `Remove ${r.suffix}`, message: `People can no longer sign in as name@${r.suffix}`, danger: true })) save(d.suffixes.filter((s) => s !== r.suffix), 'Suffix removed'); }} /> : null) },
        ]} />
      {adding !== null && d && (
        <SimpleDialog open title="Add a sign-in name suffix" onClose={() => setAdding(null)}
          actions={<><Button appearance="primary" disabled={!adding.trim()} onClick={async () => { if (await save([...d.suffixes, adding], 'Suffix added')) setAdding(null); }}>Add</Button><Button onClick={() => setAdding(null)}>Cancel</Button></>}>
          <TextField label="Suffix" value={adding} onChange={setAdding} placeholder="ad.example.org" hint={`Then users can be given sign-in names like name@suffix in addition to name@${d.domain}.`} />
        </SimpleDialog>
      )}
    </Card>
  );
}

function Overview() {
  const { data, loading, error, reload } = useAsync(() => api.get<DomainInfo>('/api/domain/info'), []);
  const dcs = useAsync(() => api.get<DcConfig[]>('/api/settings/dcs'), []);
  const [transfer, setTransfer] = useState<{ role: string; dc_id: number | null } | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const { notify, confirm } = useUi();
  const doTransfer = async () => {
    if (!transfer) return;
    if (!(await confirm({ title: 'Transfer FSMO role', message: `Transfer ${ROLE_NAMES[transfer.role]} to ${(dcs.data || []).find((d) => d.id === transfer.dc_id)?.name}?` }))) return;
    try { await api.post('/api/domain/fsmo/transfer', transfer); notify.success('Role transferred'); setTransfer(null); reload(); } catch (e) { notify.error(e); }
  };
  if (loading) return <Page title="Domain overview"><Loading /></Page>;
  return (
    <Page title="Domain overview" commands={[{ label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload }, data && { label: 'Domain object properties', onClick: () => setOpen(data.base) }]}>
      <ErrorBar error={error} />
      {data && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))', gap: 16 }}>
          <Card>
            <CardHeader header={<Text weight="semibold">Domain</Text>} />
            <KeyValues items={[
              ['DNS name', data.domain], ['NetBIOS name', data.netbios], ['Forest', data.forest], ['Distinguished name', data.base],
              ['Domain SID', <code key="sid">{data.domain_sid}</code>], ['Domain functional level', data.domain_level],
              ['Forest functional level', data.forest_level], ['Connected DC level', data.dc_level],
              ['Machine account quota', data.machine_account_quota], ['Created', fmtDate(data.created)],
              ['AD Recycle Bin', data.recycle_bin ? <Badge color="success">Enabled</Badge> : <Badge color="warning">Disabled</Badge>],
            ]} />
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">Operations masters (FSMO)</Text>} />
            <DataTable compact getKey={(r) => r.role} rows={Object.entries(data.fsmo).map(([role, v]) => ({ role, ...v }))}
              columns={[
                { key: 'role', label: 'Role', render: (r) => ROLE_NAMES[r.role] },
                { key: 'server', label: 'Holder', render: (r) => r.server || '—' },
                { key: 'x', label: '', render: (r) => <Button size="small" icon={<ArrowSwapRegular />} onClick={() => setTransfer({ role: r.role, dc_id: null })}>Transfer</Button> },
              ]} />
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">Domain controllers in directory</Text>} />
            <DataTable compact getKey={(r) => r.name} rows={data.domain_controllers} columns={[{ key: 'name', label: 'Name' }, { key: 'host', label: 'DNS name' }, { key: 'os', label: 'OS' }]} />
          </Card>
          <SuffixCard />
        </div>
      )}
      {transfer && (
        <SimpleDialog open title={`Transfer ${ROLE_NAMES[transfer.role]}`} onClose={() => setTransfer(null)}
          actions={<><Button appearance="primary" disabled={!transfer.dc_id} onClick={doTransfer}>Transfer</Button><Button onClick={() => setTransfer(null)}>Cancel</Button></>}>
          <Text>The role is transferred by binding to the target DC with your credentials. Only DCs configured in Settings are listed.</Text>
          <SelectField label="Target domain controller" value={transfer.dc_id ? String(transfer.dc_id) : ''} onChange={(v) => setTransfer({ ...transfer, dc_id: +v })}
            options={(dcs.data || []).map((d) => ({ value: String(d.id), label: `${d.name} (${d.host})` }))} />
        </SimpleDialog>
      )}
      {open && <ObjectPanel dn={open} open onClose={() => setOpen(null)} />}
    </Page>
  );
}

const POLICY_FIELDS: [keyof PolicyNumbers, string][] = [
  ['minPwdLength', 'Minimum password length'], ['pwdHistoryLength', 'Password history (remembered)'],
  ['maxPwdAgeDays', 'Maximum password age (days, 0 = never)'], ['minPwdAgeDays', 'Minimum password age (days)'],
  ['lockoutThreshold', 'Account lockout threshold (0 = never)'], ['lockoutDurationMinutes', 'Lockout duration (minutes)'],
  ['lockoutWindowMinutes', 'Reset lockout counter after (minutes)'],
];

interface PolicyNumbers {
  minPwdLength: number;
  pwdHistoryLength: number;
  maxPwdAgeDays: number;
  minPwdAgeDays: number;
  lockoutThreshold: number;
  lockoutDurationMinutes: number;
  lockoutWindowMinutes: number;
}

interface Policy extends PolicyNumbers {
  complexity: boolean;
  reversibleEncryption: boolean;
  dc_type?: string;
}

/** A fine-grained password policy (PSO). */
interface Pso extends Policy {
  dn?: string;
  name: string;
  precedence: number;
  appliesTo: string[];
  description: string;
}

function PsoEditor({ value, onClose, onSaved }: { value: Pso; onClose: () => void; onSaved: () => void }) {
  const [p, setP] = useState(value);
  const { notify } = useUi();
  const save = async () => { try { await api.post('/api/domain/fgpp', p); notify.success('Policy saved'); onSaved(); onClose(); } catch (e) { notify.error(e); } };
  return (
    <SimpleDialog open wide title={p.dn ? `Edit ${p.name}` : 'New fine-grained password policy'} onClose={onClose}
      actions={<><Button appearance="primary" onClick={save} disabled={!p.name}>Save</Button><Button onClick={onClose}>Cancel</Button></>}>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
        <TextField label="Name" value={p.name} onChange={(v) => setP({ ...p, name: v })} disabled={!!p.dn} />
        <TextField label="Precedence (lower wins)" type="number" value={p.precedence} onChange={(v) => setP({ ...p, precedence: +v })} />
        {POLICY_FIELDS.map(([k, l]) => <TextField key={k} label={l} type="number" value={p[k]} onChange={(v) => setP({ ...p, [k]: +v })} />)}
        <TextField label="Description" value={p.description} onChange={(v) => setP({ ...p, description: v })} />
      </div>
      <Checkbox label="Password must meet complexity requirements" checked={p.complexity} onChange={(_, d) => setP({ ...p, complexity: !!d.checked })} />
      <Checkbox label="Store passwords using reversible encryption" checked={p.reversibleEncryption} onChange={(_, d) => setP({ ...p, reversibleEncryption: !!d.checked })} />
      <ObjectPicker label="Applies to (users or global security groups)" types="user,group" multiple value={p.appliesTo} onChange={(v) => setP({ ...p, appliesTo: v })} />
    </SimpleDialog>
  );
}

function PasswordPolicy() {
  const { data, loading, error } = useAsync(() => api.get<Policy>('/api/domain/password-policy'), []);
  const fgpp = useAsync(() => api.get<Pso[]>('/api/domain/fgpp'), []);
  const [p, setP] = useState<Policy | null>(null);
  const [edit, setEdit] = useState<Pso | null>(null);
  const { notify, confirm } = useUi();
  useEffect(() => { if (data) setP(data); }, [data]);
  const save = async () => { try { setP(await api.put('/api/domain/password-policy', p)); notify.success('Default domain password policy saved'); } catch (e) { notify.error(e); } };
  const delPso = async (r: Pso) => {
    if (!(await confirm({ title: 'Delete policy', message: `Delete ${r.name}?`, danger: true }))) return;
    try { await api.del('/api/dir/object', { dn: r.dn }); fgpp.reload(); } catch (e) { notify.error(e); }
  };
  return (
    <Page title="Password policies">
      <ErrorBar error={error} />
      {loading || !p ? <Loading /> : (
        <Card>
          <CardHeader header={<Text weight="semibold">Default domain password & lockout policy</Text>} />
          {p.dc_type === 'windows' && <Info intent="warning">On Windows DCs the "Default Domain Policy" GPO overrides these values at the next policy refresh. Edit that GPO (Security settings) to make the change permanent.</Info>}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12 }}>
            {POLICY_FIELDS.map(([k, l]) => <TextField key={k} label={l} type="number" value={p[k]} onChange={(v) => setP({ ...p, [k]: +v })} />)}
          </div>
          <Checkbox label="Password must meet complexity requirements" checked={p.complexity} onChange={(_, d) => setP({ ...p, complexity: !!d.checked })} />
          <Checkbox label="Store passwords using reversible encryption" checked={p.reversibleEncryption} onChange={(_, d) => setP({ ...p, reversibleEncryption: !!d.checked })} />
          <div><Button appearance="primary" icon={<SaveRegular />} onClick={save}>Save</Button></div>
        </Card>
      )}
      <Card>
        <CardHeader header={<Text weight="semibold">Fine-grained password policies</Text>}
          action={<Button icon={<AddRegular />} onClick={() => setEdit({ name: '', precedence: 10, minPwdLength: 12, pwdHistoryLength: 24, complexity: true, reversibleEncryption: false, maxPwdAgeDays: 90, minPwdAgeDays: 1, lockoutThreshold: 5, lockoutDurationMinutes: 30, lockoutWindowMinutes: 30, appliesTo: [], description: '' })}>New policy</Button>} />
        <ErrorBar error={fgpp.error} />
        <DataTable<Pso> compact rows={fgpp.data} loading={fgpp.loading} onOpen={(r) => setEdit(r)} empty="No fine-grained policies"
          columns={[
            { key: 'name', label: 'Name', primary: true }, { key: 'precedence', label: 'Precedence' },
            { key: 'minPwdLength', label: 'Min length' }, { key: 'maxPwdAgeDays', label: 'Max age (days)' },
            { key: 'lockoutThreshold', label: 'Lockout after' },
            { key: 'appliesTo', label: 'Applies to', render: (r) => r.appliesTo.map(dnName).join(', ') },
            { key: 'x', label: '', render: (r) => <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => delPso(r)} /> },
          ]} />
      </Card>
      {edit && <PsoEditor value={edit} onClose={() => setEdit(null)} onSaved={fgpp.reload} />}
    </Page>
  );
}

interface SitesInfo {
  sites: { dn: string; name: string; description?: string; servers: { name: string }[] }[];
  subnets: { dn: string; name: string; site: string; location?: string; description?: string }[];
  links: { dn: string; name: string; cost: number; interval: number; sites: string[] }[];
}

function Sites() {
  const { data, loading, error, reload } = useAsync(() => api.get<SitesInfo>('/api/domain/sites'), []);
  const [dlg, setDlg] = useState<'site' | 'subnet' | null>(null);
  const [form, setForm] = useState<{ name?: string; description?: string; site?: string; location?: string }>({});
  const [open, setOpen] = useState<string | null>(null);
  const { notify } = useUi();
  const submit = async () => {
    try {
      if (dlg === 'site') await api.post('/api/domain/sites', form); else await api.post('/api/domain/subnets', form);
      notify.success('Created'); setDlg(null); setForm({}); reload();
    } catch (e) { notify.error(e); }
  };
  return (
    <Page title="Sites & subnets" commands={[
      { label: 'New site', icon: <AddRegular />, onClick: () => { setForm({ name: '', description: '' }); setDlg('site'); } },
      { label: 'New subnet', icon: <AddRegular />, onClick: () => { setForm({ name: '', site: '', location: '' }); setDlg('subnet'); } },
      { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload },
    ]}>
      <ErrorBar error={error} />
      {loading ? <Loading /> : data && (
        <>
          <Text weight="semibold">Sites</Text>
          <DataTable compact rows={data.sites} onOpen={(r) => setOpen(r.dn)} columns={[
            { key: 'name', label: 'Site', primary: true }, { key: 'description', label: 'Description' },
            { key: 'servers', label: 'Domain controllers', render: (r) => r.servers.map((s) => s.name).join(', ') },
          ]} />
          <Text weight="semibold">Subnets</Text>
          <DataTable compact rows={data.subnets} onOpen={(r) => setOpen(r.dn)} empty="No subnets defined" columns={[
            { key: 'name', label: 'Prefix', primary: true }, { key: 'site', label: 'Site' }, { key: 'location', label: 'Location' }, { key: 'description', label: 'Description' },
          ]} />
          <Text weight="semibold">Site links</Text>
          <DataTable compact rows={data.links} onOpen={(r) => setOpen(r.dn)} columns={[
            { key: 'name', label: 'Link', primary: true }, { key: 'cost', label: 'Cost' }, { key: 'interval', label: 'Replication interval (min)' },
            { key: 'sites', label: 'Sites', render: (r) => r.sites.join(', ') },
          ]} />
        </>
      )}
      {dlg && (
        <SimpleDialog open title={dlg === 'site' ? 'New site' : 'New subnet'} onClose={() => setDlg(null)} actions={<><Button appearance="primary" onClick={submit}>Create</Button><Button onClick={() => setDlg(null)}>Cancel</Button></>}>
          <TextField label={dlg === 'site' ? 'Site name' : 'Prefix (e.g. 10.1.0.0/16)'} value={form.name} onChange={(v) => setForm({ ...form, name: v })} />
          {dlg === 'site' && <TextField label="Description" value={form.description} onChange={(v) => setForm({ ...form, description: v })} />}
          {dlg === 'subnet' && (
            <>
              <SelectField label="Site" value={form.site || ''} onChange={(v) => setForm({ ...form, site: v })} options={(data?.sites || []).map((s) => ({ value: s.dn, label: s.name }))} />
              <TextField label="Location" value={form.location} onChange={(v) => setForm({ ...form, location: v })} />
            </>
          )}
        </SimpleDialog>
      )}
      {open && <ObjectPanel dn={open} open onClose={() => setOpen(null)} onChanged={reload} />}
    </Page>
  );
}

function Trusts() {
  const { data, loading, error, reload } = useAsync(() => api.get('/api/domain/trusts'), []);
  return (
    <Page title="Trusts" description="Domain and forest trusts (read-only; create trusts with samba-tool or Windows tools via the DC console)." commands={[{ label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload }]}>
      <ErrorBar error={error} />
      <DataTable rows={data} loading={loading} empty="No trusts" columns={[
        { key: 'partner', label: 'Trusted domain' }, { key: 'flat', label: 'NetBIOS' }, { key: 'direction', label: 'Direction' },
        { key: 'type', label: 'Type' }, { key: 'transitive', label: 'Transitive', render: (r) => (r.transitive ? 'Yes' : 'No') },
        { key: 'forest', label: 'Forest trust', render: (r) => (r.forest ? 'Yes' : 'No') }, { key: 'created', label: 'Created', render: (r) => fmtDate(r.created) },
      ]} />
    </Page>
  );
}

export default function Domain() {
  return (
    <Routes>
      <Route path="password-policy" element={<PasswordPolicy />} />
      <Route path="sites" element={<Sites />} />
      <Route path="trusts" element={<Trusts />} />
      <Route path="roles" element={<RoleMigration />} />
      <Route path="*" element={<Overview />} />
    </Routes>
  );
}
