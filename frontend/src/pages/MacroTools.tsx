import React, { useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Badge, Button, Card, CardHeader, Checkbox, Field, ProgressBar, Radio, RadioGroup, Spinner, Tab, TabList, Text, Textarea, tokens,
} from '@fluentui/react-components';
import {
  ArrowUploadRegular, CheckmarkCircleFilled, DismissCircleFilled, EyeRegular, PlayRegular, ArrowDownloadRegular,
  AddRegular, DeleteRegular, SearchRegular,
} from '@fluentui/react-icons';
import { api } from '../api.ts';
import {
  DataTable, ErrText, Info, Mono, ObjectPicker, OuPicker, Page, SelectField, SimpleDialog, TextField, useAsync, useUi,
} from '../components/common.tsx';
import { dnName, download, fmtDate, ouPath, toCsv } from '../util.ts';

// ================================================================== shared shapes
/** What a GPO-creating macro reports back. */
interface GpoMacroResult {
  ok: boolean;
  gpo_name: string;
  error?: string;
  steps: { label: string; ok: boolean; detail?: string }[];
  warnings?: string[];
}

// ================================================================== Deploy software with a GPO
interface SoftwareForm {
  software: string;
  gpo_name: string;
  installer_type: string;
  preset: string;
  args: string;
  detect: { mode: string; value: string; min_version: string };
  source: { mode: string; token: string; url: string; unc: string; sha256: string };
  link_to: string[];
  filter_group: string;
  wait_for_network: boolean;
}

interface Upload {
  name: string;
  progress?: number;
  token?: string;
  size?: number;
  sha256?: string;
  filename?: string;
}

interface Deployment {
  id: number;
  software: string;
  gpo_name: string;
  exists: boolean;
  installer: string;
  source: string;
  links?: string[];
  filter_group?: string;
  created: string;
  by: string;
}

const SW_EMPTY: SoftwareForm = {
  software: '', gpo_name: '', installer_type: 'msi', preset: 'msi', args: '',
  detect: { mode: 'registry', value: '', min_version: '' },
  source: { mode: 'upload', token: '', url: '', unc: '', sha256: '' },
  link_to: [], filter_group: '', wait_for_network: true,
};

function StepResult({ steps }: { steps: GpoMacroResult['steps'] }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      {steps.map((s, i) => (
        <div key={i} style={{ display: 'grid', gridTemplateColumns: '22px 1fr', gap: 8 }}>
          {s.ok ? <CheckmarkCircleFilled color={tokens.colorPaletteGreenForeground1} /> : <DismissCircleFilled color={tokens.colorPaletteRedForeground1} />}
          <span><b>{s.label}</b>{s.detail && <Text size={200} style={{ display: 'block', color: tokens.colorNeutralForeground3, overflowWrap: 'anywhere' }}>{s.detail}</Text>}</span>
        </div>
      ))}
    </div>
  );
}

export function SoftwareDeploy() {
  const presets = useAsync(() => api.get<{ presets: { id: string; label: string; type: string; args: string }[] }>('/api/macros/software/presets'), []);
  const deps = useAsync(() => api.get<{ deployments: Deployment[] }>('/api/macros/software/deployments'), []);
  const [v, setV] = useState<SoftwareForm>(SW_EMPTY);
  const [upload, setUpload] = useState<Upload | null>(null);
  const [preview, setPreview] = useState<{ plan: string[]; filename: string; script: string } | null>(null);
  const [result, setResult] = useState<GpoMacroResult | null>(null);
  const [busy, setBusy] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const { notify, confirm } = useUi();
  const navigate = useNavigate();
  const set = <K extends keyof SoftwareForm>(k: K) => (x: SoftwareForm[K]) => setV((s) => ({ ...s, [k]: x }));
  const setSource = (k: keyof SoftwareForm['source']) => (x: string) => setV((s) => ({ ...s, source: { ...s.source, [k]: x } }));
  const setDetect = (k: keyof SoftwareForm['detect']) => (x: string) => setV((s) => ({ ...s, detect: { ...s.detect, [k]: x } }));

  const pickPreset = (id: string) => {
    const p = (presets.data?.presets || []).find((x) => x.id === id);
    if (p) setV((s) => ({ ...s, preset: id, installer_type: p.type, args: p.args }));
  };
  const onFile = async (f: File | undefined) => {
    if (!f) return;
    const isMsi = /\.msi$/i.test(f.name);
    setV((s) => ({ ...s, installer_type: isMsi ? 'msi' : 'exe', preset: isMsi ? 'msi' : (s.preset === 'msi' ? 'custom' : s.preset),
      software: s.software || f.name.replace(/\.(msi|exe)$/i, '').replace(/[-_]+/g, ' ') }));
    setUpload({ progress: 0, name: f.name });
    try {
      const r = await api.upload<{ filename: string; token: string; size: number; sha256: string }>(`/api/macros/software/upload?filename=${encodeURIComponent(f.name)}`, f, (p) => setUpload({ progress: p, name: f.name }));
      setUpload({ ...r, name: r.filename });
      setV((s) => ({ ...s, source: { ...s.source, token: r.token, sha256: '' } }));
    } catch (e) { setUpload(null); notify.error(e); }
  };
  const body = (dry: boolean) => ({ ...v, dry_run: dry });
  const doPreview = async () => {
    setBusy(true);
    try { setPreview(await api.post('/api/macros/software/deploy', body(true))); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const deploy = async () => {
    if (!preview) return;
    if (!(await confirm({ title: `Deploy ${v.software}`, message: `${preview.plan.join('\n')}\n\nComputers install it at their next restart.` }))) return;
    setBusy(true);
    try {
      const r = await api.post<GpoMacroResult>('/api/macros/software/deploy', body(false));
      setResult(r); setPreview(null); deps.reload();
      if (r.ok) notify.success(`${r.gpo_name} created`); else notify.error({ message: r.error || 'Some steps failed' });
    } catch (e) { notify.error(e); } finally { setBusy(false); }
  };

  const p = (presets.data?.presets || []);
  const ready = v.software && v.detect.value && (v.source.mode !== 'upload' || v.source.token)
    && (v.source.mode !== 'url' || v.source.url) && (v.source.mode !== 'unc' || v.source.unc);
  return (
    <Page title="Deploy software"
      description="Creates a GPO whose computer startup script checks whether a program is installed and, if it isn't, fetches the installer and installs it silently. Works on Samba and Windows DCs.">
      {result && (
        <Card>
          <CardHeader header={<Text weight="semibold">{result.ok ? `“${result.gpo_name}” is ready` : `“${result.gpo_name}”: some steps failed`}</Text>}
            action={<div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <Button size="small" onClick={() => navigate('/gpo')}>Open Group Policy</Button>
              <Button size="small" appearance="primary" onClick={() => { setResult(null); setV(SW_EMPTY); setUpload(null); }}>Deploy another</Button>
            </div>} />
          {result.error && <Info intent="error">{result.error}</Info>}
          <StepResult steps={result.steps} />
          {(result.warnings || []).map((w) => <Info key={w} intent="warning">{w}</Info>)}
          <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>
            Computers install it at their next restart (gpupdate /force, then restart). On each computer, see %ProgramData%\ADAC\Software\*.log
            and the Application event log (source ADAC: 1001 installed, 1002 failed, 1003 installed but not detected).
          </Text>
        </Card>
      )}
      {!result && (
        <>
          <Card>
            <CardHeader header={<Text weight="semibold">1. The software</Text>} />
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
              <TextField label="Software name" required value={v.software} onChange={set('software')} placeholder="Brave Browser" />
              <TextField label="GPO name" value={v.gpo_name} onChange={set('gpo_name')} placeholder={`Software - ${v.software || '…'}`} />
            </div>
            <Text weight="semibold">Installer</Text>
            <RadioGroup layout="horizontal" value={v.source.mode} onChange={(_, d) => setSource('mode')(d.value)}>
              <Radio value="upload" label="Upload it (stored in the GPO's SYSVOL folder)" />
              <Radio value="url" label="Download from a URL" />
              <Radio value="unc" label="Copy from a file share" />
            </RadioGroup>
            {v.source.mode === 'upload' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <input ref={fileRef} type="file" accept=".msi,.exe" style={{ display: 'none' }} onChange={(e) => onFile(e.target.files?.[0])} />
                <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
                  <Button icon={<ArrowUploadRegular />} onClick={() => fileRef.current?.click()}>{upload ? 'Choose another file' : 'Choose .msi or .exe'}</Button>
                  {upload?.token && <Text><b>{upload.name}</b> · {((upload.size || 0) / 1048576).toFixed(1)} MB · SHA-256 {(upload.sha256 || '').slice(0, 16)}…</Text>}
                </div>
                {upload && !upload.token && <ProgressBar value={upload.progress} />}
                <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>
                  The file goes into the GPO's folder, so it replicates with the GPO and every computer the GPO applies to can read it. Keep big installers on a file share instead.
                </Text>
              </div>
            )}
            {v.source.mode === 'url' && (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
                <TextField label="Download URL" value={v.source.url} onChange={setSource('url')} placeholder="https://…/setup.msi" hint="Each computer downloads it when it installs" />
                <TextField label="SHA-256 (recommended)" value={v.source.sha256} onChange={setSource('sha256')} hint="The script refuses a file that doesn't match" />
              </div>
            )}
            {v.source.mode === 'unc' && (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
                <TextField label="Share path" value={v.source.unc} onChange={setSource('unc')} placeholder="\\fileserver\software\setup.msi"
                  hint="Computer accounts (Domain Computers) need read access" />
                <TextField label="SHA-256 (optional)" value={v.source.sha256} onChange={setSource('sha256')} />
              </div>
            )}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
              <SelectField label="Installer kind" value={v.preset} onChange={pickPreset} options={p.map((x) => ({ value: x.id, label: x.label }))} />
              <TextField label={v.installer_type === 'msi' ? 'Extra msiexec properties (optional)' : 'Silent install arguments'} value={v.args} onChange={set('args')}
                placeholder={v.installer_type === 'msi' ? 'ALLUSERS=1 INSTALLDESKTOPSHORTCUT=0' : '/S'}
                hint={v.installer_type === 'msi' ? 'Runs: msiexec /i <file> /qn /norestart /l*v <log> plus these' : 'Check the vendor\'s docs; without silent arguments the install hangs at startup'} />
            </div>
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">2. How to tell it's already installed</Text>} description="Checked at every startup; the installer only runs when this says it's missing." />
            <RadioGroup layout="horizontal" value={v.detect.mode} onChange={(_, d) => setDetect('mode')(d.value)}>
              <Radio value="registry" label="Name in Programs and Features" />
              <Radio value="file" label="A file exists" />
              <Radio value="msi" label="MSI product code" />
            </RadioGroup>
            <div style={{ display: 'grid', gridTemplateColumns: v.detect.mode === 'registry' ? '2fr 1fr' : '1fr', gap: 12 }}>
              <TextField label={v.detect.mode === 'registry' ? 'Display name (wildcards * allowed)' : v.detect.mode === 'file' ? 'File path' : 'Product code'}
                value={v.detect.value} onChange={setDetect('value')}
                placeholder={v.detect.mode === 'registry' ? 'Brave*' : v.detect.mode === 'file' ? 'C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe' : '{12345678-1234-1234-1234-123456789012}'} />
              {v.detect.mode === 'registry' && <TextField label="Minimum version (optional)" value={v.detect.min_version} onChange={setDetect('min_version')} placeholder="1.2.3" hint="Older versions get the installer again (upgrade)" />}
            </div>
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">3. Which computers</Text>} />
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 12 }}>
              <OuPicker label="Link to OUs (computers in them get it)" multiple value={v.link_to} onChange={set('link_to')} hint="Leave empty to create the GPO unlinked" />
              <ObjectPicker label="Only members of this computer group (optional)" types="group" value={v.filter_group} onChange={set('filter_group')}
                hint="Security filtering: everyone else in those OUs skips the GPO" />
            </div>
            <Checkbox label="Make computers wait for the network at startup (recommended: otherwise the script may run before SYSVOL or the download is reachable)"
              checked={v.wait_for_network} onChange={(_, d) => set('wait_for_network')(!!d.checked)} />
          </Card>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <EyeRegular />} disabled={!ready || busy} onClick={doPreview}>Preview</Button>
          </div>
        </>
      )}
      {(deps.data?.deployments || []).length > 0 && (
        <Card>
          <CardHeader header={<Text weight="semibold">Deployed with this macro</Text>} />
          <DataTable compact rows={deps.data?.deployments} getKey={(r) => r.id}
            columns={[
              { key: 'software', label: 'Software' },
              { key: 'gpo_name', label: 'GPO', render: (r) => (r.exists ? r.gpo_name : <span>{r.gpo_name} <Badge appearance="outline">deleted</Badge></span>) },
              { key: 'installer', label: 'Installer', render: (r) => `${r.installer} (${r.source})` },
              { key: 'links', label: 'Linked to', render: (r) => (r.links || []).map((l) => ouPath(l)).join(', ') || 'Not linked' },
              { key: 'filter_group', label: 'Only for', render: (r) => (r.filter_group ? dnName(r.filter_group) : 'Everyone in the OUs') },
              { key: 'created', label: 'Created', render: (r) => `${fmtDate(r.created)} · ${r.by}` },
            ]} />
        </Card>
      )}
      {preview && (
        <SimpleDialog open wide title={`Deploy ${v.software}`} onClose={() => setPreview(null)}
          actions={<><Button appearance="primary" icon={<PlayRegular />} disabled={busy} onClick={deploy}>{busy ? 'Deploying…' : 'Create the GPO'}</Button><Button onClick={() => setPreview(null)}>Cancel</Button></>}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <ul style={{ margin: 0, paddingLeft: 18 }}>{preview.plan.map((x) => <li key={x}>{x}</li>)}</ul>
            <Text weight="semibold">Startup script ({preview.filename})</Text>
            <Mono maxHeight={320}>{preview.script}</Mono>
          </div>
        </SimpleDialog>
      )}
    </Page>
  );
}

// ================================================================== Bulk group membership
interface BulkForm {
  groups: string[];
  action: string;
  source: { mode: string; text: string; ou: string; recursive: boolean; group: string; nested: boolean; ldap_filter: string; kinds: string[] };
}

interface Found {
  dn: string;
  name: string;
  account?: string;
  kind: string;
  why?: string;
}

interface BulkPlan {
  total_changes: number;
  members: Found[];
  unresolved: string[];
  ambiguous: { input: string; matches: Found[] }[];
  groups: { dn: string; name: string; error?: string; change: Found[]; skip: Found[]; current_count: number }[];
}

interface BulkResult {
  ok: boolean;
  results: { dn: string; group: string; ok: number; skipped: number; error?: string; failed: { name: string; error: string }[] }[];
}

const GB_EMPTY: BulkForm = { groups: [], action: 'add', source: { mode: 'list', text: '', ou: '', recursive: true, group: '', nested: false, ldap_filter: '', kinds: ['user'] } };

export function GroupBulk() {
  const [v, setV] = useState<BulkForm>(GB_EMPTY);
  const [plan, setPlan] = useState<BulkPlan | null>(null);
  const [result, setResult] = useState<BulkResult | null>(null);
  const [busy, setBusy] = useState(false);
  const { notify, confirm } = useUi();
  const setSrc = <K extends keyof BulkForm['source']>(k: K) => (x: BulkForm['source'][K]) => { setV((s) => ({ ...s, source: { ...s.source, [k]: x } })); setPlan(null); };
  const kinds = v.source.kinds;
  const toggleKind = (k: string) => setSrc('kinds')(kinds.includes(k) ? kinds.filter((x) => x !== k) : [...kinds, k]);
  const doPreview = async () => {
    setBusy(true); setResult(null);
    try { setPlan(await api.post<BulkPlan>('/api/macros/groups/preview', v)); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const apply = async () => {
    if (!plan) return;
    const verb = v.action === 'add' ? 'Add' : 'Remove';
    if (!(await confirm({ title: `${verb} ${plan.total_changes} membership(s)`,
      message: plan.groups.map((g) => `${g.name}: ${g.change.length} to ${v.action === 'add' ? 'add' : 'remove'}`).join('\n'), danger: v.action === 'remove' }))) return;
    setBusy(true);
    try {
      const r = await api.post<BulkResult>('/api/macros/groups/apply', v);
      setResult(r); setPlan(null);
      if (r.ok) notify.success('Group membership updated'); else notify.error({ message: 'Some changes failed: see the results' });
    } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const exportPlan = () => {
    if (!plan) return;
    const rows = plan.groups.flatMap((g) => [...g.change.map((m) => ({ group: g.name, member: m.name, account: m.account, kind: m.kind, change: v.action, dn: m.dn })),
      ...g.skip.map((m) => ({ group: g.name, member: m.name, account: m.account, kind: m.kind, change: `skip (${m.why})`, dn: m.dn }))]);
    download('group-changes.csv', toCsv(rows, ['group', 'member', 'account', 'kind', 'change', 'dn'].map((k) => ({ key: k, label: k }))));
  };
  const s = v.source;
  return (
    <Page title="Group membership" description="Add or remove many members to or from one or more groups at once, with a preview of exactly what changes.">
      <Card>
        <CardHeader header={<Text weight="semibold">1. Groups and action</Text>} />
        <ObjectPicker label="Groups" types="group" multiple value={v.groups} onChange={(x) => { setV({ ...v, groups: x }); setPlan(null); }} required />
        <RadioGroup layout="horizontal" value={v.action} onChange={(_, d) => { setV({ ...v, action: d.value }); setPlan(null); }}>
          <Radio value="add" label="Add members" />
          <Radio value="remove" label="Remove members" />
        </RadioGroup>
      </Card>
      <Card>
        <CardHeader header={<Text weight="semibold">2. Who</Text>} />
        <TabList selectedValue={s.mode} onTabSelect={(_, d) => setSrc('mode')(String(d.value))}>
          <Tab value="list">Paste a list</Tab>
          <Tab value="ou">Everyone in an OU</Tab>
          <Tab value="group">Members of a group</Tab>
          <Tab value="filter">LDAP filter</Tab>
        </TabList>
        {s.mode === 'list' && (
          <Field label="Usernames, UPNs, email addresses, display names, computer names or DNs"
            hint="One per line, or separated by commas/semicolons. A pasted CSV column works too.">
            <Textarea rows={8} value={s.text} onChange={(e) => setSrc('text')(e.target.value)} style={{ fontFamily: 'monospace' }}
              placeholder={'jdoe\njane.smith@example.com\nCN=Bob Lee,OU=Staff,DC=example,DC=com\nPC-0042'} />
          </Field>
        )}
        {s.mode === 'ou' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <OuPicker value={s.ou} onChange={setSrc('ou')} />
            <Checkbox label="Include sub-OUs" checked={s.recursive} onChange={(_, d) => setSrc('recursive')(!!d.checked)} />
          </div>
        )}
        {s.mode === 'group' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <ObjectPicker label="Copy the members of" types="group" value={s.group} onChange={setSrc('group')} />
            <Checkbox label="Include members of nested groups" checked={s.nested} onChange={(_, d) => setSrc('nested')(!!d.checked)} />
          </div>
        )}
        {s.mode === 'filter' && (
          <TextField label="LDAP filter" value={s.ldap_filter} onChange={setSrc('ldap_filter')} placeholder="(&(department=Sales)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
            hint="Combined with the object types below. The example: enabled users in Sales." />
        )}
        {s.mode !== 'list' && (
          <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
            {['user', 'computer', 'group', 'contact'].map((k) => <Checkbox key={k} label={`${k[0].toUpperCase()}${k.slice(1)}s`} checked={kinds.includes(k)} onChange={() => toggleKind(k)} />)}
          </div>
        )}
      </Card>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button appearance="primary" icon={busy && !plan ? <Spinner size="extra-tiny" /> : <EyeRegular />} disabled={busy || !v.groups.length} onClick={doPreview}>Preview changes</Button>
      </div>
      {plan && (
        <Card>
          <CardHeader header={<Text weight="semibold">3. Preview: {plan.total_changes} change(s) · {plan.members.length} object(s) found</Text>}
            action={<div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <Button size="small" icon={<ArrowDownloadRegular />} onClick={exportPlan}>Export CSV</Button>
              <Button size="small" appearance="primary" icon={<PlayRegular />} disabled={busy || !plan.total_changes} onClick={apply}>
                {v.action === 'add' ? 'Add' : 'Remove'} {plan.total_changes}</Button>
            </div>} />
          {plan.unresolved.length > 0 && <Info intent="warning" title={`${plan.unresolved.length} not found (skipped)`}>{plan.unresolved.join(', ')}</Info>}
          {plan.ambiguous.length > 0 && (
            <Info intent="warning" title={`${plan.ambiguous.length} ambiguous (skipped): use the username or DN instead`}>
              {plan.ambiguous.map((a) => `${a.input} → ${a.matches.map((m) => m.account || m.name).join(' / ')}`).join('; ')}
            </Info>
          )}
          {plan.groups.map((g) => (
            <div key={g.dn} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <Text weight="semibold">{g.name} {g.error ? <ErrText>{g.error}</ErrText>
                : <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>· {g.change.length} to {v.action}, {g.skip.length} unchanged, {g.current_count} member(s) now</Text>}</Text>
              {!g.error && (g.change.length + g.skip.length > 0) && (
                <DataTable<Found & { ch?: boolean }> compact pageSize={50} rows={[...g.change.map((m) => ({ ...m, ch: true })), ...g.skip]} getKey={(r) => r.dn}
                  columns={[
                    { key: 'ch', label: '', render: (r) => (r.ch ? <Badge appearance="tint" color={v.action === 'add' ? 'success' : 'danger'}>{v.action === 'add' ? 'Add' : 'Remove'}</Badge>
                      : <Badge appearance="outline">{r.why}</Badge>) },
                    { key: 'name', label: 'Name' }, { key: 'account', label: 'Account' }, { key: 'kind', label: 'Type' },
                    { key: 'dn', label: 'Location', render: (r) => ouPath(r.dn.split(',').slice(1).join(',')) },
                  ]} />
              )}
            </div>
          ))}
        </Card>
      )}
      {result && (
        <Card>
          <CardHeader header={<Text weight="semibold">Done</Text>} />
          <DataTable compact rows={result.results} getKey={(r) => r.dn}
            columns={[
              { key: 'group', label: 'Group' },
              { key: 'ok', label: v.action === 'add' ? 'Added' : 'Removed' },
              { key: 'skipped', label: 'Unchanged' },
              { key: 'failed', label: 'Failed', render: (r) => (r.error || (r.failed.length ? r.failed.map((f) => `${f.name}: ${f.error}`).join('; ') : '0')) },
            ]} />
        </Card>
      )}
    </Page>
  );
}

// ================================================================== shared: GPO macro result + history
function GpoResult({ result, onAgain }: { result: GpoMacroResult; onAgain: () => void }) {
  const navigate = useNavigate();
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">{result.ok ? `“${result.gpo_name}” is ready` : `“${result.gpo_name}”: some steps failed`}</Text>}
        action={<div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Button size="small" onClick={() => navigate('/gpo')}>Open Group Policy</Button>
          <Button size="small" appearance="primary" onClick={onAgain}>Create another</Button>
        </div>} />
      {result.error && <Info intent="error">{result.error}</Info>}
      <StepResult steps={result.steps} />
      {(result.warnings || []).map((w) => <Info key={w} intent="warning">{w}</Info>)}
      <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>
        Clients pick it up at the next Group Policy refresh (about 90 minutes, or gpupdate /force). Drive and printer mappings apply at the next sign-in; local group changes at the next refresh or restart.
      </Text>
    </Card>
  );
}

function GpoHistory({ kind, reloadKey }: { kind: string; reloadKey: number }) {
  const h = useAsync(() => api.get<{ items: { id: number; gpo_name: string; exists: boolean; summary: string; links?: string[]; created: string; by: string }[] }>(`/api/macros/gpp/history?kind=${kind}`), [kind, reloadKey]);
  const items = h.data?.items || [];
  if (!items.length) return null;
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">Created with this macro</Text>} />
      <DataTable compact rows={items} getKey={(r) => r.id}
        columns={[
          { key: 'gpo_name', label: 'GPO', render: (r) => (r.exists ? r.gpo_name : <span>{r.gpo_name} <Badge appearance="outline">deleted</Badge></span>) },
          { key: 'summary', label: 'Settings' },
          { key: 'links', label: 'Linked to', render: (r) => (r.links || []).map((l) => ouPath(l)).join(', ') || 'Not linked' },
          { key: 'created', label: 'Created', render: (r) => `${fmtDate(r.created)} · ${r.by}` },
        ]} />
    </Card>
  );
}

/** Dry run of a Group Policy Preferences macro: the plan and the XML files it would write. */
interface GppPreview {
  gpo_name: string;
  plan: string[];
  files: { path: string; content: string }[];
  warnings?: string[];
}

function PreviewDialog({ preview, title, busy, onCreate, onClose }: { preview: GppPreview; title: string; busy: boolean; onCreate: () => void; onClose: () => void }) {
  return (
    <SimpleDialog open wide title={title} onClose={onClose}
      actions={<><Button appearance="primary" icon={<PlayRegular />} disabled={busy} onClick={onCreate}>{busy ? 'Creating…' : 'Create the GPO'}</Button><Button onClick={onClose}>Cancel</Button></>}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {(preview.warnings || []).map((w) => <Info key={w} intent="warning">{w}</Info>)}
        <ul style={{ margin: 0, paddingLeft: 18 }}>{preview.plan.map((x) => <li key={x}>{x}</li>)}</ul>
        {preview.files.map((f) => (
          <div key={f.path} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <Text weight="semibold">{f.path.replace(/\//g, '\\')}</Text>
            <Mono maxHeight={220}>{f.content.replace(/></g, '>\n<')}</Mono>
          </div>
        ))}
      </div>
    </SimpleDialog>
  );
}

// ================================================================== Stale accounts
interface StaleForm {
  kinds: string[];
  days: number | string;
  base: string;
  include_disabled: boolean;
  include_never: boolean;
  skip_admins: boolean;
  skip_service: boolean;
  exclude_groups: string[];
}

interface StaleRow {
  dn: string;
  name: string;
  account: string;
  kind: string;
  enabled: boolean;
  last_logon?: string | null;
  pwd_last_set?: string | null;
  days_inactive: number;
  created?: string;
  os?: string;
  description?: string;
  location: string;
}

interface StaleScan {
  rows: StaleRow[];
  days: number;
  dc: string;
  truncated?: boolean;
  skipped?: Record<string, number>;
}

const ST_EMPTY: StaleForm = { kinds: ['user', 'computer'], days: 90, base: '', include_disabled: false, include_never: true, skip_admins: true, skip_service: true, exclude_groups: [] };
const daysAgo = (iso: string | null | undefined) => (iso ? Math.floor((Date.now() - new Date(iso).getTime()) / 86400000) : null);

export function StaleAccounts() {
  const [v, setV] = useState<StaleForm>(ST_EMPTY);
  const [scan, setScan] = useState<StaleScan | null>(null);
  const [sel, setSel] = useState(new Set<string>());
  const [act, setAct] = useState<{ action: 'disable' | 'move' | 'delete'; target_ou: string; disable_too: boolean; note: boolean }>({ action: 'disable', target_ou: '', disable_too: true, note: true });
  const [result, setResult] = useState<{ ok: number; failed: number; results: { dn: string; name: string; ok: boolean; done: string[]; error?: string }[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const { notify, confirm } = useUi();
  const set = <K extends keyof StaleForm>(k: K) => (x: StaleForm[K]) => setV((s) => ({ ...s, [k]: x }));
  const toggleKind = (k: string) => set('kinds')(v.kinds.includes(k) ? v.kinds.filter((x) => x !== k) : [...v.kinds, k]);
  const doScan = async () => {
    setBusy(true); setResult(null);
    try {
      const r = await api.post<StaleScan>('/api/macros/stale/scan', { ...v, days: Number(v.days) || 0 });
      setScan(r); setSel(new Set(r.rows.map((x) => x.dn)));
    } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const verb = { disable: 'Disable', move: 'Move', delete: 'Delete' }[act.action];
  const apply = async () => {
    if (!scan) return;
    const n = sel.size;
    const what = act.action === 'delete' ? `Delete ${n} account(s). Group memberships are lost; without the AD Recycle Bin they can't be fully restored.`
      : act.action === 'move' ? `Move ${n} account(s) to ${ouPath(act.target_ou)}${act.disable_too ? ' and disable them' : ''}.`
        : `Disable ${n} account(s)${act.note ? ' and note it in their description' : ''}.`;
    if (!(await confirm({ title: `${verb} ${n} stale account(s)`, message: `${what}\n\nAccounts that signed in since the scan are skipped.`, danger: act.action === 'delete' }))) return;
    setBusy(true);
    try {
      const r = await api.post<NonNullable<typeof result>>('/api/macros/stale/apply', { ...act, dns: [...sel], days: scan.days });
      setResult(r);
      if (!r.failed) notify.success(`${verb}: ${r.ok} account(s)`); else notify.error({ message: `${r.ok} done, ${r.failed} skipped or failed: see the results` });
      const done = new Set(r.results.filter((x) => x.ok).map((x) => x.dn));
      if (act.action !== 'disable') setScan((s) => s && ({ ...s, rows: s.rows.filter((x) => !done.has(x.dn)) }));
      else setScan((s) => s && ({ ...s, rows: s.rows.map((x) => (done.has(x.dn) ? { ...x, enabled: false } : x)) }));
      setSel(new Set());
    } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const exportCsv = () => scan && download('stale-accounts.csv', toCsv(scan.rows, ['name', 'account', 'kind', 'enabled', 'last_logon', 'pwd_last_set', 'days_inactive', 'created', 'os', 'description', 'dn']
    .map((k) => ({ key: k, label: k }))));
  const sk: Record<string, number> = scan?.skipped || {};
  return (
    <Page title="Stale accounts" description="Find users and computers nobody has used for a while, then disable, move or delete them, with a preview and a re-check before every change.">
      <Card>
        <CardHeader header={<Text weight="semibold">1. What to look for</Text>} />
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12, alignItems: 'end' }}>
          <TextField label="No sign-in for at least (days)" type="number" min={14} value={v.days} onChange={set('days')} hint="At least 14: lastLogonTimestamp is updated every 9–14 days" />
          <OuPicker label="Search in (optional)" value={v.base} onChange={set('base')} hint="Default: the whole domain" />
          <ObjectPicker label="Leave members of these groups alone" types="group" multiple value={v.exclude_groups} onChange={set('exclude_groups')} hint="Nested members too" />
        </div>
        <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
          <Checkbox label="Users" checked={v.kinds.includes('user')} onChange={() => toggleKind('user')} />
          <Checkbox label="Computers" checked={v.kinds.includes('computer')} onChange={() => toggleKind('computer')} />
          <Checkbox label="Include accounts that never signed in" checked={v.include_never} onChange={(_, d) => set('include_never')(!!d.checked)} />
          <Checkbox label="Include accounts that are already disabled" checked={v.include_disabled} onChange={(_, d) => set('include_disabled')(!!d.checked)} />
          <Checkbox label="Skip admin accounts (adminCount=1)" checked={v.skip_admins} onChange={(_, d) => set('skip_admins')(!!d.checked)} />
          <Checkbox label="Skip service accounts (users with an SPN)" checked={v.skip_service} onChange={(_, d) => set('skip_service')(!!d.checked)} />
        </div>
        <div><Button appearance="primary" icon={busy && !scan ? <Spinner size="extra-tiny" /> : <SearchRegular />} disabled={busy || !v.kinds.length} onClick={doScan}>Find stale accounts</Button></div>
      </Card>
      {scan && (
        <Card>
          <CardHeader header={<Text weight="semibold">2. {scan.rows.length} account(s) inactive for {scan.days}+ days</Text>}
            description={`Read from ${scan.dc}. Never changed: DCs, built-in accounts, your own and the service account${sk.protected ? ` (${sk.protected} here)` : ''}.`
              + `${sk.admins ? ` Skipped ${sk.admins} admin account(s).` : ''}${sk.service ? ` Skipped ${sk.service} service account(s).` : ''}${sk.groups ? ` Skipped ${sk.groups} in excluded groups.` : ''}`
              + `${sk.recent_password ? ` ${sk.recent_password} computer(s) changed their password recently, so they're still on.` : ''}`}
            action={<Button size="small" icon={<ArrowDownloadRegular />} disabled={!scan.rows.length} onClick={exportCsv}>Export CSV</Button>} />
          {scan.truncated && <Info intent="warning">Only the first 10,000 are shown: narrow the search to an OU.</Info>}
          <DataTable compact pageSize={100} rows={scan.rows} getKey={(r) => r.dn} selection={sel} onSelectionChange={setSel} empty="Nothing stale here."
            columns={[
              { key: 'name', label: 'Name' },
              { key: 'account', label: 'Account' },
              { key: 'kind', label: 'Type' },
              { key: 'enabled', label: 'State', render: (r) => (r.enabled ? <Badge appearance="tint" color="success">Enabled</Badge> : <Badge appearance="tint" color="informative">Disabled</Badge>) },
              { key: 'last_logon', label: 'Last sign-in', sort: (r) => r.last_logon || '', render: (r) => (r.last_logon ? fmtDate(r.last_logon) : <Badge appearance="outline">never</Badge>) },
              { key: 'days_inactive', label: 'Days', sort: (r) => r.days_inactive },
              { key: 'pwd_last_set', label: 'Password set', render: (r) => (r.pwd_last_set ? `${daysAgo(r.pwd_last_set)} d ago` : '') },
              { key: 'os', label: 'OS' },
              { key: 'location', label: 'Location', render: (r) => ouPath(r.location) },
            ]} />
          {scan.rows.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <Text weight="semibold">3. What to do with the {sel.size} selected</Text>
              <RadioGroup layout="horizontal" value={act.action} onChange={(_, d) => setAct({ ...act, action: d.value as typeof act.action })}>
                <Radio value="disable" label="Disable" />
                <Radio value="move" label="Move to an OU" />
                <Radio value="delete" label="Delete" />
              </RadioGroup>
              {act.action === 'disable' && <Checkbox label="Note the date and last sign-in in the description" checked={act.note} onChange={(_, d) => setAct({ ...act, note: !!d.checked })} />}
              {act.action === 'move' && (
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12, alignItems: 'end' }}>
                  <OuPicker label="Move to" value={act.target_ou} onChange={(x) => setAct({ ...act, target_ou: x })} />
                  <div style={{ display: 'flex', flexDirection: 'column' }}>
                    <Checkbox label="Disable them too" checked={act.disable_too} onChange={(_, d) => setAct({ ...act, disable_too: !!d.checked })} />
                    {act.disable_too && <Checkbox label="Note it in the description" checked={act.note} onChange={(_, d) => setAct({ ...act, note: !!d.checked })} />}
                  </div>
                </div>
              )}
              {act.action === 'delete' && <Info intent="warning">Deleting removes the accounts and their group memberships. Disable or move them first and delete later, once nobody has missed them.</Info>}
              <div>
                <Button appearance="primary" icon={<PlayRegular />} disabled={busy || !sel.size || (act.action === 'move' && !act.target_ou)} onClick={apply}>
                  {verb} {sel.size}
                </Button>
              </div>
            </div>
          )}
        </Card>
      )}
      {result && (
        <Card>
          <CardHeader header={<Text weight="semibold">Done: {result.ok} changed, {result.failed} skipped or failed</Text>} />
          <DataTable compact rows={result.results} getKey={(r) => r.dn}
            columns={[
              { key: 'ok', label: '', render: (r) => (r.ok ? <CheckmarkCircleFilled color={tokens.colorPaletteGreenForeground1} /> : <DismissCircleFilled color={tokens.colorPaletteRedForeground1} />) },
              { key: 'name', label: 'Account' },
              { key: 'done', label: 'Result', render: (r) => (r.ok ? r.done.join(', ') : r.error) },
            ]} />
        </Card>
      )}
    </Page>
  );
}

// ================================================================== Map drives & printers
const ROW: React.CSSProperties = { display: 'flex', gap: 8, alignItems: 'flex-end', paddingBottom: 8, borderBottom: `1px solid ${tokens.colorNeutralStroke3}` };
const ROW_FIELDS: React.CSSProperties = { flex: 1, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 8, alignItems: 'end' };
const LETTERS = 'DEFGHIJKLMNOPQRSTUVWXYZ'.split('').map((l) => ({ value: l, label: `${l}:` }));
interface Drive {
  letter: string;
  path: string;
  label: string;
  group: string;
  reconnect: boolean;
}

interface Printer {
  path: string;
  default: boolean;
  group: string;
}

interface DriveForm {
  gpo_name: string;
  drives: Drive[];
  printers: Printer[];
  link_to: string[];
}

const DM_EMPTY: DriveForm = { gpo_name: '', drives: [{ letter: 'S', path: '', label: '', group: '', reconnect: true }], printers: [], link_to: [] };

export function DriveMaps() {
  const [v, setV] = useState<DriveForm>(DM_EMPTY);
  const [preview, setPreview] = useState<GppPreview | null>(null);
  const [result, setResult] = useState<GpoMacroResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [hist, setHist] = useState(0);
  const { notify } = useUi();
  const setDrive = <K extends keyof Drive>(i: number, k: K) => (x: Drive[K]) => setV((s) => ({ ...s, drives: s.drives.map((r, j) => (j === i ? { ...r, [k]: x } : r)) }));
  const setPrinter = <K extends keyof Printer>(i: number, k: K) => (x: Printer[K]) => setV((s) => ({ ...s, printers: s.printers.map((r, j) => (j === i ? { ...r, [k]: x } : r)) }));
  const delRow = (list: 'drives' | 'printers', i: number) => setV((s) => (list === 'drives'
    ? { ...s, drives: s.drives.filter((_, j) => j !== i) } : { ...s, printers: s.printers.filter((_, j) => j !== i) }));
  const nextLetter = () => LETTERS.map((l) => l.value).reverse().find((l) => !v.drives.some((d) => d.letter === l)) || 'Z';
  const body = (dry: boolean) => ({ ...v, dry_run: dry });
  const doPreview = async () => {
    setBusy(true);
    try { setPreview(await api.post<GppPreview>('/api/macros/drives/deploy', body(true))); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const create = async () => {
    setBusy(true);
    try {
      const r = await api.post<GpoMacroResult>('/api/macros/drives/deploy', body(false));
      setResult(r); setPreview(null); setHist((x) => x + 1);
      if (r.ok) notify.success(`${r.gpo_name} created`); else notify.error({ message: r.error || 'Some steps failed' });
    } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const ready = v.gpo_name.trim() && (v.drives.length || v.printers.length) && v.drives.every((d) => d.path) && v.printers.every((p) => p.path);
  return (
    <Page title="Map drives & printers" description="Creates a GPO (Group Policy Preferences) that maps network drives and connects shared printers when users sign in, each optionally only for members of a group.">
      {result && <GpoResult result={result} onAgain={() => { setResult(null); setV(DM_EMPTY); }} />}
      {!result && (
        <>
          <Card>
            <CardHeader header={<Text weight="semibold">1. GPO</Text>} />
            <TextField label="GPO name" required value={v.gpo_name} onChange={(x) => setV({ ...v, gpo_name: x })} placeholder="Drive maps - Sales" />
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">2. Drives</Text>}
              action={<Button size="small" icon={<AddRegular />} onClick={() => setV({ ...v, drives: [...v.drives, { letter: nextLetter(), path: '', label: '', group: '', reconnect: true }] })}>Add drive</Button>} />
            {v.drives.length === 0 && <Text style={{ color: tokens.colorNeutralForeground3 }}>No drives.</Text>}
            {v.drives.map((d, i) => (
              <div key={i} style={ROW}><div style={ROW_FIELDS}>
                <SelectField label="Letter" value={d.letter} onChange={setDrive(i, 'letter')} options={LETTERS} />
                <TextField label="Share path" value={d.path} onChange={setDrive(i, 'path')} placeholder="\\fileserver\sales" />
                <TextField label="Label (optional)" value={d.label} onChange={setDrive(i, 'label')} placeholder="Sales" />
                <ObjectPicker label="Only for members of (optional)" types="group" value={d.group} onChange={setDrive(i, 'group')} placeholder="Everyone the GPO applies to" />
                </div><Button appearance="subtle" icon={<DeleteRegular />} aria-label="Remove" onClick={() => delRow('drives', i)} />
              </div>
            ))}
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">3. Printers</Text>}
              action={<Button size="small" icon={<AddRegular />} onClick={() => setV({ ...v, printers: [...v.printers, { path: '', default: false, group: '' }] })}>Add printer</Button>} />
            {v.printers.length === 0 && <Text style={{ color: tokens.colorNeutralForeground3 }}>No printers.</Text>}
            {v.printers.map((p, i) => (
              <div key={i} style={ROW}><div style={ROW_FIELDS}>
                <TextField label="Shared printer" value={p.path} onChange={setPrinter(i, 'path')} placeholder="\\printserver\HP-Floor2" />
                <Checkbox label="Set as default" checked={p.default} onChange={(_, d) => setPrinter(i, 'default')(!!d.checked)} />
                <ObjectPicker label="Only for members of (optional)" types="group" value={p.group} onChange={setPrinter(i, 'group')} placeholder="Everyone the GPO applies to" />
                </div><Button appearance="subtle" icon={<DeleteRegular />} aria-label="Remove" onClick={() => delRow('printers', i)} />
              </div>
            ))}
            {v.printers.length > 0 && (
              <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>
                Since the 2021 PrintNightmare fixes, standard users can only connect if the printer's driver is already on the PC or the print server is approved in the computers' Point and Print policy.
              </Text>
            )}
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">4. Which users</Text>} />
            <OuPicker label="Link to OUs (users in them get the mappings)" multiple value={v.link_to} onChange={(x) => setV({ ...v, link_to: x })}
              hint="User settings: pick the OUs that hold the user accounts. Leave empty to create the GPO unlinked." />
          </Card>
          <div><Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <EyeRegular />} disabled={!ready || busy} onClick={doPreview}>Preview</Button></div>
        </>
      )}
      <GpoHistory kind="macro.drive_map" reloadKey={hist} />
      {preview && <PreviewDialog preview={preview} title={`Create ${preview.gpo_name}`} busy={busy} onCreate={create} onClose={() => setPreview(null)} />}
    </Page>
  );
}

// ================================================================== Local admin rights
interface LocalAdminForm {
  gpo_name: string;
  rules: { local_sid: string; members: string[] }[];
  link_to: string[];
  filter_group: string;
}

const LA_EMPTY: LocalAdminForm = { gpo_name: '', rules: [{ local_sid: 'S-1-5-32-544', members: [] }], link_to: [], filter_group: '' };

export function LocalAdmins() {
  const lg = useAsync(() => api.get<{ groups: { sid: string; label: string }[] }>('/api/macros/localadmin/groups'), []);
  const [v, setV] = useState<LocalAdminForm>(LA_EMPTY);
  const [preview, setPreview] = useState<GppPreview | null>(null);
  const [result, setResult] = useState<GpoMacroResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [hist, setHist] = useState(0);
  const { notify, confirm } = useUi();
  const groups = lg.data?.groups || [];
  const setRule = <K extends keyof LocalAdminForm['rules'][number]>(i: number, k: K) => (x: LocalAdminForm['rules'][number][K]) => setV((s) => ({ ...s, rules: s.rules.map((r, j) => (j === i ? { ...r, [k]: x } : r)) }));
  const body = (dry: boolean) => ({ ...v, dry_run: dry });
  const doPreview = async () => {
    setBusy(true);
    try { setPreview(await api.post<GppPreview>('/api/macros/localadmin/deploy', body(true))); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const create = async () => {
    if (!preview) return;
    if (preview.warnings?.length && !(await confirm({ title: 'Link to domain controllers?', message: preview.warnings.join('\n'), danger: true }))) return;
    setBusy(true);
    try {
      const r = await api.post<GpoMacroResult>('/api/macros/localadmin/deploy', body(false));
      setResult(r); setPreview(null); setHist((x) => x + 1);
      if (r.ok) notify.success(`${r.gpo_name} created`); else notify.error({ message: r.error || 'Some steps failed' });
    } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const unused = groups.find((g) => !v.rules.some((r) => r.local_sid === g.sid));
  const ready = v.gpo_name.trim() && v.rules.some((r) => r.members.length);
  return (
    <Page title="Local admin rights" description="Creates a GPO (Group Policy Preferences) that adds domain groups or users to local groups such as Administrators or Remote Desktop Users on the computers it applies to. Existing members stay.">
      {result && <GpoResult result={result} onAgain={() => { setResult(null); setV(LA_EMPTY); }} />}
      {!result && (
        <>
          <Card>
            <CardHeader header={<Text weight="semibold">1. GPO</Text>} />
            <TextField label="GPO name" required value={v.gpo_name} onChange={(x) => setV({ ...v, gpo_name: x })} placeholder="Local admins - Sales workstations" />
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">2. Who goes into which local group</Text>}
              action={unused && <Button size="small" icon={<AddRegular />} onClick={() => setV({ ...v, rules: [...v.rules, { local_sid: unused.sid, members: [] }] })}>Add local group</Button>} />
            {v.rules.map((r, i) => (
              <div key={i} style={ROW}><div style={ROW_FIELDS}>
                <SelectField label="Local group on the computers" value={r.local_sid} onChange={setRule(i, 'local_sid')}
                  options={groups.filter((g) => g.sid === r.local_sid || !v.rules.some((x) => x.local_sid === g.sid)).map((g) => ({ value: g.sid, label: g.label }))} />
                <ObjectPicker label="Domain groups or users to add" types="group,user" multiple value={r.members} onChange={setRule(i, 'members')} />
                </div><Button appearance="subtle" icon={<DeleteRegular />} aria-label="Remove" disabled={v.rules.length === 1} onClick={() => setV({ ...v, rules: v.rules.filter((_, j) => j !== i) })} />
              </div>
            ))}
            <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Prefer a dedicated group (for example “Workstation Admins - Sales”) over individual users. Domain Users and Domain Computers are refused.</Text>
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">3. Which computers</Text>} />
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 12 }}>
              <OuPicker label="Link to OUs (computers in them get it)" multiple value={v.link_to} onChange={(x) => setV({ ...v, link_to: x })} hint="Leave empty to create the GPO unlinked" />
              <ObjectPicker label="Only computers in this group (optional)" types="group" value={v.filter_group} onChange={(x) => setV({ ...v, filter_group: x })}
                hint="Security filtering: other computers in those OUs skip the GPO" />
            </div>
          </Card>
          <div><Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <EyeRegular />} disabled={!ready || busy} onClick={doPreview}>Preview</Button></div>
        </>
      )}
      <GpoHistory kind="macro.local_groups" reloadKey={hist} />
      {preview && <PreviewDialog preview={preview} title={`Create ${preview.gpo_name}`} busy={busy} onCreate={create} onClose={() => setPreview(null)} />}
    </Page>
  );
}
