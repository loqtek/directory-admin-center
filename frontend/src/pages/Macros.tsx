import React, { useEffect, useState } from 'react';
import { Route, Routes, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { macrosChanged } from '../components/QuickActions.tsx';
import {
  Badge, Button, Card, CardHeader, Checkbox, Dropdown, Field, Input, Option, Radio, RadioGroup, Switch, Tab, TabList,
  Text, Textarea, tokens, Tooltip,
} from '@fluentui/react-components';
import {
  AddRegular, DeleteRegular, EditRegular, PlayRegular, PersonAddRegular, PersonDeleteRegular, ArrowUploadRegular,
  ArrowDownloadRegular, EyeRegular, SaveRegular, ArrowUpRegular, ArrowDownRegular, LockClosedRegular,
} from '@fluentui/react-icons';
import { api } from '../api.ts';
import {
  DataTable, ErrText, ErrorBar, Info, KeyValues, Loading, ObjectPicker, OuPicker, Page, SelectField, Section, TextField, useAsync, useUi, useUpnSuffixes,
} from '../components/common.tsx';
import { PasswordReveal } from '../components/dialogs.tsx';
import { LicencePicker, MsOutcome, useMsOptions } from '../components/M365.tsx';
import { MAIL_LABEL, MacroMailSection, MailOutcome, PROVIDERS } from '../components/MailAccounts.tsx';
import type { MacroMail, MailCreated, Provider } from '../components/MailAccounts.tsx';
import type { MsCreated } from '../components/M365.tsx';
import { useAuth } from '../App.tsx';
import { DriveMaps, GroupBulk, LocalAdmins, SoftwareDeploy, StaleAccounts } from './MacroTools.tsx';
import CustomMacros from './CustomMacros.tsx';
import type { CustomMacro } from './CustomMacros.tsx';
import type { KeyValue } from '../components/common.tsx';
import { dnName, download, ouPath, parseCsv, toCsv } from '../util.ts';

// ------------------------------------------------------------------ shapes (macros.py)
interface OnboardField {
  attr: string;
  label: string;
  prompt?: boolean;
  required?: boolean;
  /** For prompted fields the default value, otherwise the template. */
  default?: string;
  choices?: string[];
  kind?: 'user' | 'date';
  help?: string;
}

interface OnboardConfig {
  parent: string;
  prompt_ou: boolean;
  ou_choices: string[];
  cn_template: string;
  groups: string[];
  prompt_groups: boolean;
  password_mode: 'generate' | 'prompt';
  must_change: boolean;
  enabled: boolean;
  password_never_expires: boolean;
  copy_groups_from: string;
  /** Sign-in name suffix for {upn_suffix}; empty = the domain. */
  upn_suffix?: string;
  /** Let the operator pick the suffix when onboarding. */
  prompt_upn_suffix?: boolean;
  /** Also create a Microsoft 365 account. address is a template for the part before the @. */
  m365?: { enabled: boolean; address: string; domain: string; licences: string[]; usage_location: string };
  google?: MacroMail;
  stalwart?: MacroMail;
  fields: OnboardField[];
}

interface OffboardParams {
  template?: string;
  target?: string;
  keep?: string[];
  groups?: string[];
  attributes?: Record<string, string>;
}

interface OffboardStep {
  id: string;
  enabled: boolean;
  locked?: boolean;
  params?: OffboardParams;
}

interface OffboardConfig {
  fields: { key: string; label: string; required?: boolean }[];
  steps: OffboardStep[];
}

interface Macro {
  id?: number;
  name: string;
  type: string;
  description: string;
  quick?: boolean;
  onboard?: OnboardConfig;
  offboard?: OffboardConfig;
  custom?: CustomMacro['custom'];
}

type OnboardMacro = Macro & { onboard: OnboardConfig };
type OffboardMacro = Macro & { offboard: OffboardConfig };
const isOnboard = (m: Macro): m is OnboardMacro => !!m.onboard;
const isOffboard = (m: Macro): m is OffboardMacro => !!m.offboard;

/** What the macro would create (dry run) or created. */
interface OnboardPreview {
  dn: string;
  displayName: string;
  sAMAccountName: string;
  userPrincipalName: string;
  attributes: Record<string, string>;
  groups: string[];
  password_mode: string;
  enabled: boolean;
  must_change: boolean;
  microsoft?: { address: string; warnings: string[] } | null;
  accounts?: Partial<Record<Provider, { address: string; warnings: string[] }>>;
}

interface OnboardResult {
  microsoft?: MsCreated;
  accounts?: Partial<Record<Provider, MailCreated>>;
  done?: boolean;
  dn?: string;
  password?: string;
  preview: OnboardPreview;
  missing?: string[];
  conflicts?: string[];
  warnings?: string[];
  error?: string;
}

type FormValues = Record<string, string | string[] | undefined>;

const COMMON_ATTRS: [string, string][] = [
  ['givenName', 'First name'], ['sn', 'Last name'], ['initials', 'Initials'], ['displayName', 'Display name'],
  ['sAMAccountName', 'Username'], ['userPrincipalName', 'UPN'], ['mail', 'Email'], ['title', 'Job title'],
  ['department', 'Department'], ['company', 'Company'], ['manager', 'Manager'], ['physicalDeliveryOfficeName', 'Office'],
  ['telephoneNumber', 'Phone'], ['mobile', 'Mobile'], ['employeeID', 'Employee ID'], ['employeeType', 'Employee type'],
  ['description', 'Description'], ['streetAddress', 'Street'], ['l', 'City'], ['st', 'State'], ['postalCode', 'Postal code'],
  ['co', 'Country'], ['homeDirectory', 'Home folder'], ['homeDrive', 'Home drive'], ['scriptPath', 'Logon script'],
  ['profilePath', 'Profile path'], ['extensionAttribute1', 'Extension attribute 1'], ['info', 'Notes'],
];

// ================================================================== run onboarding
function OnboardForm({ macro }: { macro: OnboardMacro }) {
  const cfg = macro.onboard;
  const prompted = cfg.fields.filter((f) => f.prompt);
  const suffixes = useUpnSuffixes();
  const [values, setValues] = useState<FormValues>({});
  const [result, setResult] = useState<OnboardResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [bulk, setBulk] = useState<{ rows: Record<string, string>[]; results: OnboardResult[] | null; dry?: boolean } | null>(null);
  const { notify } = useUi();
  useEffect(() => { setValues({}); setResult(null); setBulk(null); }, [macro.id]);
  const set = (k: string, v: string | string[]) => setValues((p) => ({ ...p, [k]: v }));
  const str = (k: string) => values[k] as string | undefined;

  const run = async (dry: boolean) => {
    setBusy(true); setError(null);
    try {
      const r = await api.post<OnboardResult>(`/api/macros/${macro.id}/run`, { values, dry_run: dry });
      setResult(r);
      if (r.done) notify.success('User created', r.dn);
    } catch (e) { setError(e); } finally { setBusy(false); }
  };

  const onCsv = async (file: File) => {
    const rows = parseCsv(await file.text());
    setBulk({ rows, results: null });
  };
  const runBulk = async (dry: boolean) => {
    if (!bulk) return;
    setBusy(true); setError(null);
    try {
      const r = await api.post<{ results: OnboardResult[] }>(`/api/macros/${macro.id}/bulk`, { rows: bulk.rows, dry_run: dry });
      setBulk({ ...bulk, results: r.results, dry });
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  const csvTemplate = () => {
    const cols = [...prompted.map((f) => f.attr), ...(cfg.prompt_ou ? ['__ou'] : []), ...(cfg.prompt_upn_suffix ? ['__upn_suffix'] : []), ...(cfg.password_mode === 'prompt' ? ['__password'] : [])];
    download(`${macro.name}-template.csv`, cols.join(',') + '\n');
  };

  if (result?.done) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <Info intent="success" title="User created">{result.dn}</Info>
        <KeyValues items={[['Username', result.preview.sAMAccountName], ['UPN', result.preview.userPrincipalName], ['Groups', result.preview.groups.map(dnName).join(', ') || 'None']]} />
        <PasswordReveal password={result.password} label={result.microsoft?.ok ? 'Temporary password, for AD and Microsoft 365' : undefined} />
        {result.microsoft && <MsOutcome r={result.microsoft} />}
        {PROVIDERS.map((p) => result.accounts?.[p] && <MailOutcome key={p} p={p} r={result.accounts[p]!} />)}
        {!!result.microsoft && !result.microsoft.ok && <Text>Open the user and use the Microsoft 365 tab to create it.</Text>}
        {!!result.warnings?.length && <Info intent="warning" title="Warnings">{result.warnings.join('\n')}</Info>}
        <div><Button appearance="primary" onClick={() => { setResult(null); setValues({}); }}>Onboard another user</Button></div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, maxWidth: 820 }}>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12 }}>
        {prompted.map((f) => (f.kind === 'user' || f.attr === 'manager' ? (
          <ObjectPicker key={f.attr} label={f.label} required={f.required} types="user" value={str(f.attr)} onChange={(v) => set(f.attr, v)} />
        ) : f.choices?.length ? (
          <SelectField key={f.attr} label={`${f.label}${f.required ? ' *' : ''}`} value={str(f.attr) || ''} onChange={(v) => set(f.attr, v)} options={f.choices.map((c) => ({ value: c, label: c }))} />
        ) : (
          <TextField key={f.attr} label={f.label} required={f.required} hint={f.help} type={f.kind === 'date' ? 'date' : 'text'} value={str(f.attr)} onChange={(v) => set(f.attr, v)} placeholder={f.default ? `Default: ${f.default}` : ''} />
        )))}
      </div>
      {cfg.prompt_ou && <OuPicker value={str('__ou') || cfg.parent} onChange={(v) => set('__ou', v)} restrictTo={cfg.ou_choices?.length ? cfg.ou_choices : undefined} required />}
      {cfg.prompt_upn_suffix && !!suffixes?.suffixes.length && (
        <SelectField label="Sign-in suffix" value={str('__upn_suffix') || cfg.upn_suffix || suffixes.domain} onChange={(v) => set('__upn_suffix', v)}
          options={suffixes.all.map((s) => ({ value: s, label: `@${s}` }))} />
      )}
      {cfg.prompt_groups && <ObjectPicker label="Additional groups" types="group" multiple value={(values.__groups as string[] | undefined) || []} onChange={(v) => set('__groups', v)} />}
      {cfg.password_mode === 'prompt' && <TextField label="Password" type="password" required value={str('__password')} onChange={(v) => set('__password', v)} />}
      <ErrorBar error={error} />
      {result && !result.done && (
        <Card>
          <CardHeader header={<Text weight="semibold">Preview</Text>} />
          {!!result.missing?.length && <Info intent="warning" title="Missing information">{result.missing.join(', ')}</Info>}
          {!!result.conflicts?.length && <Info intent="error" title="Conflicts">{result.conflicts.join(', ')}</Info>}
          <KeyValues items={[
            ['Object', result.preview.dn], ['Display name', result.preview.displayName], ['Username', result.preview.sAMAccountName],
            ['UPN', result.preview.userPrincipalName], ...Object.entries(result.preview.attributes).map(([k, v]): KeyValue => [k, k === 'manager' ? dnName(v) : v]),
            ['Groups', result.preview.groups.map(dnName).join(', ') || 'None'],
            ['Password', result.preview.password_mode === 'generate' ? 'Generated automatically' : 'As entered'],
            ['Account', `${result.preview.enabled ? 'Enabled' : 'Disabled'}${result.preview.must_change ? ', must change password at first sign-in' : ''}`],
            !!result.preview.microsoft && ['Microsoft 365', [result.preview.microsoft.address, ...result.preview.microsoft.warnings].join('. ')],
            ...PROVIDERS.map((p): KeyValue => { const a = result.preview.accounts?.[p]; return a ? [MAIL_LABEL[p], [a.address, ...a.warnings].join('. ')] : null; }),
          ]} />
        </Card>
      )}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button icon={<EyeRegular />} disabled={busy} onClick={() => run(true)}>Preview</Button>
        <Button appearance="primary" icon={<PlayRegular />} disabled={busy} onClick={() => run(false)}>{busy ? 'Working…' : 'Create user'}</Button>
      </div>
      <Section title="Bulk onboarding from CSV" actions={<Button size="small" icon={<ArrowDownloadRegular />} onClick={csvTemplate}>Download CSV template</Button>}>
        <Text size={200}>Columns are the prompted attribute names{cfg.prompt_ou ? ', plus __ou (OU distinguished name)' : ''}{cfg.prompt_upn_suffix ? ', plus __upn_suffix (sign-in suffix)' : ''}{cfg.password_mode === 'prompt' ? ', plus __password' : ''}.</Text>
        <div><input type="file" accept=".csv,text/csv" onChange={(e) => { const f = e.target.files?.[0]; if (f) onCsv(f); }} /></div>
        {bulk && (
          <>
            <Text>{bulk.rows.length} row(s) loaded.</Text>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <Button icon={<EyeRegular />} disabled={busy} onClick={() => runBulk(true)}>Validate all</Button>
              <Button appearance="primary" icon={<ArrowUploadRegular />} disabled={busy} onClick={() => runBulk(false)}>Create all</Button>
            </div>
            {bulk.results && (
              <>
                <DataTable compact getKey={(r) => r.i} rows={bulk.results.map((r, i) => ({ ...r, i }))}
                  columns={[
                    { key: 'i', label: '#', render: (r) => r.i + 1, width: 40 },
                    { key: 'user', label: 'Username', render: (r) => r.preview?.sAMAccountName },
                    { key: 'status', label: 'Result', render: (r) => (r.done ? <><Badge color="success">Created</Badge>{r.microsoft && !r.microsoft.ok && <ErrText>Microsoft 365: {r.microsoft.error}</ErrText>}{PROVIDERS.map((p) => r.accounts?.[p] && !r.accounts[p]!.ok && <ErrText key={p}>{MAIL_LABEL[p]}: {r.accounts[p]!.error}</ErrText>)}</> : r.error || r.missing?.length || r.conflicts?.length ? <ErrText>{r.error || [...(r.missing || []), ...(r.conflicts || [])].join(', ')}</ErrText> : <Badge color="informative">OK to create</Badge>) },
                    { key: 'password', label: 'Password', render: (r) => (r.password ? <code>{r.password}</code> : '') },
                  ]} />
                {!bulk.dry && <Button icon={<ArrowDownloadRegular />} onClick={() => bulk.results && download('onboarding-results.csv', toCsv(bulk.results.map((r) => ({ user: r.preview?.sAMAccountName, upn: r.preview?.userPrincipalName, dn: r.dn, password: r.password, microsoft: r.microsoft?.ok ? r.microsoft.address : '', mail: PROVIDERS.map((p) => (r.accounts?.[p]?.ok ? r.accounts[p]!.address : '')).filter(Boolean).join('; '), error: r.error || r.microsoft?.error || PROVIDERS.map((p) => r.accounts?.[p]?.error).find(Boolean) || [...(r.missing || []), ...(r.conflicts || [])].join('; ') })), [{ key: 'user', label: 'sAMAccountName' }, { key: 'upn', label: 'UPN' }, { key: 'dn', label: 'DN' }, { key: 'password', label: 'Password' }, { key: 'microsoft', label: 'Microsoft 365' }, { key: 'mail', label: 'Google / mail server' }, { key: 'error', label: 'Error' }]))}>Download results (contains passwords)</Button>}
              </>
            )}
          </>
        )}
      </Section>
    </div>
  );
}

// ================================================================== run offboarding
interface OffboardResult {
  done?: boolean;
  ok?: boolean;
  missing?: string[];
  user?: { displayName: string; sAMAccountName: string; groups: string[] };
  log?: OffboardLine[];
  plan?: OffboardLine[];
}

interface OffboardLine {
  label?: string;
  step?: string;
  ok?: boolean;
  error?: string;
  groups?: string[];
  value?: string;
  target?: string;
}

function OffboardForm({ macro, labels }: { macro: OffboardMacro; labels: Record<string, string> }) {
  const [params] = useSearchParams();
  const cfg = macro.offboard;
  const [user, setUser] = useState(params.get('user') || '');
  const [values, setValues] = useState<Record<string, string>>({});
  const [steps, setSteps] = useState<Record<string, boolean>>(() => Object.fromEntries(cfg.steps.map((s) => [s.id, !!s.enabled])));
  const [result, setResult] = useState<OffboardResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { confirm } = useUi();
  useEffect(() => { setSteps(Object.fromEntries(cfg.steps.map((s) => [s.id, !!s.enabled]))); setResult(null); }, [macro.id, cfg.steps]);

  const run = async (dry: boolean) => {
    if (!dry && !(await confirm({ title: 'Offboard user', message: `Run "${macro.name}" on ${dnName(user)}? Some steps (like removing group memberships) are recorded in the audit log but are not undone automatically.`, confirmLabel: 'Offboard', danger: true }))) return;
    setBusy(true); setError(null);
    try { setResult(await api.post<OffboardResult>(`/api/macros/${macro.id}/run`, { values, target_dn: user, steps, dry_run: dry })); } catch (e) { setError(e); } finally { setBusy(false); }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, maxWidth: 820 }}>
      <ObjectPicker label="User to offboard" types="user" required value={user} onChange={(v) => { setUser(v); setResult(null); }} />
      {cfg.fields.map((f) => <TextField key={f.key} label={f.label} required={f.required} value={values[f.key]} onChange={(v) => setValues({ ...values, [f.key]: v })} />)}
      <Field label="Steps">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
          {cfg.steps.map((s) => (
            <Checkbox key={s.id} disabled={s.locked} checked={!!steps[s.id]} onChange={(_, d) => setSteps({ ...steps, [s.id]: !!d.checked })}
              label={<span>{labels[s.id] || s.id}{s.locked && <LockClosedRegular style={{ marginLeft: 6, verticalAlign: 'middle' }} />}{s.id === 'move' && s.params?.target ? ` → ${ouPath(s.params.target)}` : ''}</span>} />
          ))}
        </div>
      </Field>
      {steps.move && !cfg.steps.find((s) => s.id === 'move')?.params?.target && <OuPicker label="Move to OU" value={values.__target_ou} onChange={(v) => setValues({ ...values, __target_ou: v })} />}
      <ErrorBar error={error} />
      {result && (
        <Card>
          <CardHeader header={<Text weight="semibold">{result.done ? (result.ok ? 'Offboarding complete' : 'Offboarding finished with errors') : 'Plan'}</Text>} />
          {!!result.missing?.length && <Info intent="warning" title="Missing information">{result.missing.join(', ')}</Info>}
          {result.user && <Text size={200}>{result.user.displayName} ({result.user.sAMAccountName}) · member of {result.user.groups.length} group(s)</Text>}
          <ol style={{ margin: 0, paddingLeft: 20 }}>
            {(result.log || result.plan || []).map((p, i) => (
              <li key={i} style={{ marginBottom: 4 }}>
                {p.label || p.step}
                {p.ok === true && <Badge color="success" style={{ marginLeft: 8 }}>Done</Badge>}
                {p.ok === false && <ErrText style={{ display: 'block' }}>{p.error}</ErrText>}
                {p.groups && <div style={{ fontSize: 12, color: tokens.colorNeutralForeground3 }}>{p.groups.map(dnName).join(', ') || 'No groups'}</div>}
                {p.value && <div style={{ fontSize: 12, color: tokens.colorNeutralForeground3 }}>“{p.value}”</div>}
                {p.target && <div style={{ fontSize: 12, color: tokens.colorNeutralForeground3 }}>→ {ouPath(p.target)}</div>}
              </li>
            ))}
          </ol>
        </Card>
      )}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button icon={<EyeRegular />} disabled={!user || busy} onClick={() => run(true)}>Preview</Button>
        <Button appearance="primary" icon={<PersonDeleteRegular />} disabled={!user || busy} onClick={() => run(false)}>{busy ? 'Working…' : 'Offboard'}</Button>
      </div>
    </div>
  );
}

function RunPage({ type }: { type: 'onboard' | 'offboard' }) {
  const { data, loading, error } = useAsync(() => api.get<Macro[]>('/api/macros'), []);
  const labels = useAsync(() => api.get<Record<string, string>>('/api/macros/steps'), []);
  const list = (data || []).filter((m) => m.type === type);
  const [selected, setSelected] = useState<number | null>(null);
  const nav = useNavigate();
  useEffect(() => { if (list.length && !list.find((m) => m.id === selected)) setSelected(list[0].id ?? null); }, [list, selected]);
  const { key: visit } = useLocation();
  const [params] = useSearchParams();
  useEffect(() => { // a quick action names its macro: ?macro=<id>
    const want = Number(params.get('macro'));
    if (want && (data || []).some((m) => m.id === want && m.type === type)) setSelected(want);
  }, [visit, data]); // eslint-disable-line react-hooks/exhaustive-deps
  const macro = list.find((m) => m.id === selected);
  return (
    <Page title={type === 'onboard' ? 'Onboard a user' : 'Offboard a user'}
      description={type === 'onboard' ? 'Pick a macro, fill in only the fields it asks for, and the rest is filled in for you.' : 'Pick a macro, choose the user and which steps to run.'}
      actions={<Button icon={<EditRegular />} onClick={() => nav('/macros/manage')}>Manage macros</Button>}>
      <ErrorBar error={error} />
      {loading ? <Loading /> : list.length === 0 ? <Info>No {type} macros yet. Create one under Manage macros.</Info> : (
        <>
          <TabList selectedValue={selected} onTabSelect={(_, d) => setSelected(Number(d.value))}>
            {list.map((m) => <Tab key={m.id} value={m.id} icon={type === 'onboard' ? <PersonAddRegular /> : <PersonDeleteRegular />}>{m.name}</Tab>)}
          </TabList>
          {macro?.description && <Text style={{ color: tokens.colorNeutralForeground3 }}>{macro.description}</Text>}
          {macro && (isOnboard(macro) ? <OnboardForm macro={macro} /> : isOffboard(macro) ? <OffboardForm macro={macro} labels={labels.data || {}} /> : null)}
        </>
      )}
    </Page>
  );
}

// ================================================================== macro editor
const NEW_ONBOARD: OnboardMacro = {
  name: 'New onboarding macro', type: 'onboard', description: '',
  onboard: {
    parent: '', prompt_ou: false, ou_choices: [], cn_template: '{givenName} {sn}', groups: [], prompt_groups: false, password_mode: 'generate',
    must_change: true, enabled: true, password_never_expires: false, copy_groups_from: '',
    fields: [
      { attr: 'givenName', label: 'First name', prompt: true, required: true, default: '' },
      { attr: 'sn', label: 'Last name', prompt: true, required: true, default: '' },
      { attr: 'displayName', label: 'Display name', prompt: false, default: '{givenName} {sn}' },
      { attr: 'sAMAccountName', label: 'Username', prompt: false, default: '{givenName|first:1|lower|ascii}{sn|lower|ascii|first:19}' },
      { attr: 'userPrincipalName', label: 'UPN', prompt: false, default: '{sAMAccountName}@{upn_suffix}' },
    ],
  },
};
const NEW_OFFBOARD: OffboardMacro = {
  name: 'New offboarding macro', type: 'offboard', description: '',
  offboard: {
    fields: [{ key: 'reason', label: 'Reason', required: false }],
    steps: ['disable', 'reset_password', 'remove_groups', 'description', 'clear_manager', 'hide_gal', 'expire_now', 'move', 'remove_from', 'set_attributes']
      .map((id) => ({ id, enabled: ['disable', 'reset_password', 'description'].includes(id), locked: id === 'disable', params: id === 'description' ? { template: 'Disabled {date} by {operator}. {reason}' } : {} })),
  },
};

function OnboardEditor({ m, setM }: { m: OnboardMacro; setM: (m: Macro) => void }) {
  const o = m.onboard;
  const setO = <K extends keyof OnboardConfig>(k: K, v: OnboardConfig[K]) => setM({ ...m, onboard: { ...o, [k]: v } });
  const setField = <K extends keyof OnboardField>(i: number, k: K, v: OnboardField[K]) => setO('fields', o.fields.map((f, j) => (j === i ? { ...f, [k]: v } : f)));
  const moveField = (i: number, d: number) => { const f = [...o.fields]; const [x] = f.splice(i, 1); f.splice(i + d, 0, x); setO('fields', f); };
  const [newAttr, setNewAttr] = useState('');
  const suffixes = useUpnSuffixes();
  const { me } = useAuth();
  const msOpts = useMsOptions(!!me.m365);
  const mo = msOpts.data;
  const ms = o.m365 || { enabled: false, address: '{givenName|lower|ascii}.{sn|lower|ascii}', domain: '', licences: [], usage_location: '' };
  const msDomains = (mo?.domains || []).filter((d) => !d.federated);
  const setMs = (patch: Partial<typeof ms>) => setO('m365', { ...ms, domain: ms.domain || (msDomains.find((d) => d.default) || msDomains[0])?.name || '', ...patch });
  // Choosing a suffix also points a UPN template that ends in @{domain} at {upn_suffix}, so the choice takes effect.
  const applySuffix = (patch: Partial<OnboardConfig>) => setM({ ...m, onboard: { ...o, ...patch,
    fields: o.fields.map((f) => (f.attr === 'userPrincipalName' && !f.prompt && /@\{domain\}$/.test(f.default || '') ? { ...f, default: (f.default || '').replace(/@\{domain\}$/, '@{upn_suffix}') } : f)) } });
  return (
    <>
      <Section title="Fields" actions={<Text size={200}>Prompted fields are shown to the operator. Others are computed from their template.</Text>}>
        <Text size={200}>Templates: <code>{'{attr}'}</code> with filters <code>lower upper title trim ascii nospace first:N last:N replace:a:b default:x</code>, e.g. <code>{'{givenName|first:1|lower}{sn|lower|ascii}'}</code>. Also <code>{'{domain} {netbios} {date} {operator}'}</code>, and <code>{'{upn_suffix}'}</code> for the sign-in suffix chosen below.</Text>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, overflowX: 'auto' }}>
          {o.fields.map((f, i) => (
            <div key={i} style={{ display: 'grid', gridTemplateColumns: '150px 150px 80px 90px 1fr 110px', gap: 8, alignItems: 'center', padding: 6, background: f.prompt ? tokens.colorBrandBackground2 : tokens.colorNeutralBackground3, borderRadius: 4 }}>
              <Tooltip content="LDAP attribute" relationship="label"><Input size="small" value={f.attr} onChange={(e) => setField(i, 'attr', e.target.value)} /></Tooltip>
              <Input size="small" value={f.label} placeholder="Label" onChange={(e) => setField(i, 'label', e.target.value)} />
              <Switch checked={!!f.prompt} label="Ask" onChange={(_, d) => setField(i, 'prompt', !!d.checked)} />
              <Checkbox checked={!!f.required} disabled={!f.prompt} label="Req." onChange={(_, d) => setField(i, 'required', !!d.checked)} />
              <Input size="small" value={f.default || ''} placeholder={f.prompt ? 'Default value (optional)' : 'Template, e.g. {givenName} {sn}'} onChange={(e) => setField(i, 'default', e.target.value)}
                contentAfter={f.prompt && f.attr !== 'manager' ? <Tooltip content="Choices (comma separated) — turns the field into a dropdown" relationship="label"><Button size="small" appearance="transparent" onClick={() => { const c = prompt('Choices, comma separated', (f.choices || []).join(', ')); if (c !== null) setField(i, 'choices', c.split(',').map((x) => x.trim()).filter(Boolean)); }}>{f.choices?.length ? `${f.choices.length} choices` : 'choices'}</Button></Tooltip> : null} />
              <span>
                <Button size="small" appearance="subtle" icon={<ArrowUpRegular />} disabled={i === 0} onClick={() => moveField(i, -1)} />
                <Button size="small" appearance="subtle" icon={<ArrowDownRegular />} disabled={i === o.fields.length - 1} onClick={() => moveField(i, 1)} />
                <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => setO('fields', o.fields.filter((_, j) => j !== i))} />
              </span>
            </div>
          ))}
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Dropdown placeholder="Add a field" value={newAttr} onOptionSelect={(_, d) => setNewAttr(d.optionValue || '')} style={{ minWidth: 240 }}>
            {COMMON_ATTRS.filter(([a]) => !o.fields.some((f) => f.attr === a)).map(([a, l]) => <Option key={a} value={a} text={l}>{l} ({a})</Option>)}
          </Dropdown>
          <Button icon={<AddRegular />} disabled={!newAttr} onClick={() => { const l = COMMON_ATTRS.find(([a]) => a === newAttr)?.[1] || newAttr; setO('fields', [...o.fields, { attr: newAttr, label: l, prompt: true, required: false, default: '', kind: newAttr === 'manager' ? 'user' : undefined }]); setNewAttr(''); }}>Add</Button>
          <Button onClick={() => setO('fields', [...o.fields, { attr: '', label: 'Custom', prompt: true, required: false, default: '' }])}>Add custom attribute</Button>
        </div>
      </Section>
      <Section title="Placement & groups">
        <OuPicker label="Default OU" value={o.parent} onChange={(v) => setO('parent', v)} />
        <Switch label="Let the operator choose the OU" checked={!!o.prompt_ou} onChange={(_, d) => setO('prompt_ou', !!d.checked)} />
        {o.prompt_ou && <OuPicker label="Limit OU choices to (optional)" multiple value={o.ou_choices || []} onChange={(v) => setO('ou_choices', v)} />}
        <TextField label="Object name (CN) template" value={o.cn_template} onChange={(v) => setO('cn_template', v)} />
        {!!suffixes?.suffixes.length && (
          <>
            <SelectField label="Sign-in suffix ({upn_suffix})" value={o.upn_suffix || suffixes.domain} onChange={(v) => applySuffix({ upn_suffix: v === suffixes.domain ? '' : v })}
              options={suffixes.all.map((s) => ({ value: s, label: `@${s}` }))} hint="Used where a template says {upn_suffix}, like the UPN field." />
            <Switch label="Let the operator choose the sign-in suffix" checked={!!o.prompt_upn_suffix} onChange={(_, d) => applySuffix({ prompt_upn_suffix: !!d.checked })} />
          </>
        )}
        <ObjectPicker label="Always add to groups" types="group" multiple value={o.groups || []} onChange={(v) => setO('groups', v)} />
        <Switch label="Let the operator add more groups" checked={!!o.prompt_groups} onChange={(_, d) => setO('prompt_groups', !!d.checked)} />
        <ObjectPicker label="Copy group memberships from template user (optional)" types="user" value={o.copy_groups_from} onChange={(v) => setO('copy_groups_from', v || '')} />
      </Section>
      <Section title="Password & account">
        <RadioGroup value={o.password_mode} onChange={(_, d) => setO('password_mode', d.value as OnboardConfig['password_mode'])} layout="horizontal">
          <Radio value="generate" label="Generate a random password" />
          <Radio value="prompt" label="Operator enters the password" />
        </RadioGroup>
        <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
          <Checkbox label="Must change password at first sign-in" checked={!!o.must_change} onChange={(_, d) => setO('must_change', !!d.checked)} />
          <Checkbox label="Account enabled" checked={!!o.enabled} onChange={(_, d) => setO('enabled', !!d.checked)} />
          <Checkbox label="Password never expires" checked={!!o.password_never_expires} onChange={(_, d) => setO('password_never_expires', !!d.checked)} />
        </div>
      </Section>
      {(!!me.m365 || ms.enabled) && (
        <Section title="Microsoft 365">
          <ErrorBar error={msOpts.error} />
          {mo?.synced && <Info intent="warning">This tenant is synced from AD, so the sync creates the Microsoft accounts. Leave this off.</Info>}
          <Switch label="Also create a Microsoft 365 account with email" checked={ms.enabled} onChange={(_, d) => setMs({ enabled: !!d.checked })} />
          {ms.enabled && (
            <>
              <TextField label="Email address template (before the @)" value={ms.address} onChange={(v) => setMs({ address: v })} hint="The address also goes into the AD user's Email attribute" />
              {mo && <SelectField label="Domain" value={ms.domain} onChange={(v) => setMs({ domain: v })} options={msDomains.map((d) => ({ value: d.name, label: `@${d.name}` }))} />}
              {mo && <LicencePicker o={mo} value={ms.licences} onChange={(v) => setMs({ licences: v })} owned={ms.licences} />}
              <TextField label="Usage location" value={ms.usage_location} onChange={(v) => setMs({ usage_location: v.toUpperCase() })} maxLength={2} placeholder={mo?.usage_location || 'US'} hint="Two-letter country code. Empty: the default from Settings" />
              <Text size={200}>It gets the same temporary password as the AD account. Whoever runs this macro needs the “Manage Microsoft 365 accounts” permission.</Text>
            </>
          )}
        </Section>
      )}
      {PROVIDERS.map((p) => <MacroMailSection key={p} p={p} value={o[p]} onChange={(v) => setO(p, v)} />)}
    </>
  );
}

function OffboardEditor({ m, setM, labels }: { m: OffboardMacro; setM: (m: Macro) => void; labels: Record<string, string> }) {
  const o = m.offboard;
  const setO = <K extends keyof OffboardConfig>(k: K, v: OffboardConfig[K]) => setM({ ...m, offboard: { ...o, [k]: v } });
  const allSteps = Object.keys(labels);
  const steps: OffboardStep[] = [...o.steps, ...allSteps.filter((id) => !o.steps.some((s) => s.id === id)).map((id) => ({ id, enabled: false, params: {} }))];
  const setStep = (id: string, patch: Partial<OffboardStep>) => setO('steps', steps.map((s) => (s.id === id ? { ...s, ...patch } : s)));
  const setParam = <K extends keyof OffboardParams>(id: string, k: K, v: OffboardParams[K]) => { const s = steps.find((x) => x.id === id); setStep(id, { params: { ...(s?.params || {}), [k]: v } }); };
  return (
    <>
      <Section title="Fields to ask for" actions={<Button size="small" icon={<AddRegular />} onClick={() => setO('fields', [...o.fields, { key: `field${o.fields.length + 1}`, label: 'New field', required: false }])}>Add field</Button>}>
        <Text size={200}>Available in templates as <code>{'{key}'}</code>, e.g. <code>{'{reason}'}</code>.</Text>
        {o.fields.map((f, i) => (
          <div key={i} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <Input size="small" value={f.key} onChange={(e) => setO('fields', o.fields.map((x, j) => (j === i ? { ...x, key: e.target.value } : x)))} />
            <Input size="small" value={f.label} onChange={(e) => setO('fields', o.fields.map((x, j) => (j === i ? { ...x, label: e.target.value } : x)))} />
            <Checkbox label="Required" checked={!!f.required} onChange={(_, d) => setO('fields', o.fields.map((x, j) => (j === i ? { ...x, required: !!d.checked } : x)))} />
            <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => setO('fields', o.fields.filter((_, j) => j !== i))} />
          </div>
        ))}
      </Section>
      <Section title="Steps" actions={<Text size={200}>“On by default” steps are pre-ticked; locked steps can't be unticked by the operator.</Text>}>
        {steps.map((s) => (
          <div key={s.id} style={{ display: 'flex', flexDirection: 'column', gap: 6, padding: 8, background: tokens.colorNeutralBackground3, borderRadius: 4 }}>
            <div style={{ display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap' }}>
              <Text weight="semibold" style={{ minWidth: 300 }}>{labels[s.id] || s.id}</Text>
              <Switch label="On by default" checked={!!s.enabled} onChange={(_, d) => setStep(s.id, { enabled: !!d.checked })} />
              <Checkbox label="Locked" checked={!!s.locked} onChange={(_, d) => setStep(s.id, { locked: !!d.checked })} />
            </div>
            {s.id === 'remove_groups' && <ObjectPicker label="Keep these groups" types="group" multiple value={s.params?.keep || []} onChange={(v) => setParam(s.id, 'keep', v)} />}
            {s.id === 'remove_from' && <ObjectPicker label="Groups to remove from" types="group" multiple value={s.params?.groups || []} onChange={(v) => setParam(s.id, 'groups', v)} />}
            {s.id === 'description' && <TextField label="Description template" value={s.params?.template} onChange={(v) => setParam(s.id, 'template', v)} />}
            {s.id === 'move' && <OuPicker label="Target OU (leave empty to ask the operator)" value={s.params?.target} onChange={(v) => setParam(s.id, 'target', v)} />}
            {s.id === 'set_attributes' && (
              <Field label="Attributes to set (one per line: attribute=template; empty value clears)">
                <Textarea rows={3} style={{ fontFamily: 'monospace' }}
                  value={Object.entries(s.params?.attributes || {}).map(([k, v]) => `${k}=${v}`).join('\n')}
                  onChange={(e) => setParam(s.id, 'attributes', Object.fromEntries(e.target.value.split('\n').filter((l) => l.includes('=')).map((l) => [l.split('=')[0].trim(), l.split('=').slice(1).join('=')])))} />
              </Field>
            )}
          </div>
        ))}
      </Section>
    </>
  );
}

const TYPE_BADGE: Record<string, ['brand' | 'informative' | 'warning', string]> = { onboard: ['brand', 'Onboarding'], custom: ['informative', 'Custom'], offboard: ['warning', 'Offboarding'] };

function ManagePage() {
  const { data, loading, error, reload } = useAsync(() => api.get<Macro[]>('/api/macros'), []);
  const labels = useAsync(() => api.get<Record<string, string>>('/api/macros/steps'), []);
  const [edit, setEdit] = useState<Macro | null>(null);
  const nav = useNavigate();
  const { notify, confirm } = useUi();
  const save = async () => {
    if (!edit) return;
    try { const r = await api.post<{ id: number }>('/api/macros', edit); notify.success('Macro saved'); setEdit({ ...edit, id: r.id }); reload(); macrosChanged(); } catch (e) { notify.error(e); }
  };
  const del = async (m: Macro) => {
    if (!(await confirm({ title: 'Delete macro', message: `Delete "${m.name}"?`, danger: true }))) return;
    try { await api.del(`/api/macros/${m.id}`); reload(); macrosChanged(); if (edit?.id === m.id) setEdit(null); } catch (e) { notify.error(e); }
  };
  if (edit) {
    return (
      <Page title={edit.id ? `Edit macro: ${edit.name}` : 'New macro'}
        actions={<><Button appearance="primary" icon={<SaveRegular />} onClick={save}>Save</Button><Button onClick={() => setEdit(null)}>Back</Button></>}>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12, maxWidth: 1000 }}>
          <TextField label="Name" value={edit.name} onChange={(v) => setEdit({ ...edit, name: v })} />
          <TextField label="Description" value={edit.description} onChange={(v) => setEdit({ ...edit, description: v })} />
        </div>
        <Switch label="Show in quick actions" checked={!!edit.quick} onChange={(_, d) => setEdit({ ...edit, quick: !!d.checked })} />
        <div style={{ maxWidth: 1100 }}>
          {isOnboard(edit) ? <OnboardEditor m={edit} setM={setEdit} /> : isOffboard(edit) ? <OffboardEditor m={edit} setM={setEdit} labels={labels.data || {}} /> : null}
        </div>
      </Page>
    );
  }
  return (
    <Page title="Manage macros" description="Onboarding and offboarding macros, and your own custom ones."
      commands={[
        { label: 'New custom macro', icon: <AddRegular />, onClick: () => nav('/macros/custom?new=1') },
        { label: 'New onboarding macro', icon: <PersonAddRegular />, onClick: () => setEdit(JSON.parse(JSON.stringify(NEW_ONBOARD))) },
        { label: 'New offboarding macro', icon: <PersonDeleteRegular />, onClick: () => setEdit(JSON.parse(JSON.stringify(NEW_OFFBOARD))) },
      ]}>
      <ErrorBar error={error} />
      <DataTable rows={data} loading={loading} getKey={(r) => r.id ?? r.name} onOpen={(r) => (r.type === 'custom' ? nav(`/macros/custom?edit=${r.id}`) : setEdit(JSON.parse(JSON.stringify(r))))}
        columns={[
          { key: 'name', label: 'Name', primary: true },
          { key: 'type', label: 'Type', render: (r) => { const [color, text] = TYPE_BADGE[r.type] || TYPE_BADGE.offboard; return <Badge appearance="tint" color={color}>{text}</Badge>; } },
          { key: 'description', label: 'Description' },
          { key: 'prompts', label: 'Operator fills in', render: (r) => (r.onboard ? r.onboard.fields.filter((f) => f.prompt) : (r.offboard || r.custom)?.fields || []).map((f) => f.label).join(', ') },
          { key: 'actions', label: '', render: (r) => <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => del(r)} /> },
        ]} />
    </Page>
  );
}

export default function Macros() {
  return (
    <Routes>
      <Route path="onboard" element={<RunPage type="onboard" key="on" />} />
      <Route path="offboard" element={<RunPage type="offboard" key="off" />} />
      <Route path="manage" element={<ManagePage />} />
      <Route path="software" element={<SoftwareDeploy />} />
      <Route path="custom" element={<CustomMacros />} />
      <Route path="groups" element={<GroupBulk />} />
      <Route path="stale" element={<StaleAccounts />} />
      <Route path="drives" element={<DriveMaps />} />
      <Route path="localadmin" element={<LocalAdmins />} />
      <Route path="*" element={<RunPage type="onboard" />} />
    </Routes>
  );
}
