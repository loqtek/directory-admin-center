import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Badge, Button, Card, CardHeader, Checkbox, Field, Menu, MenuGroup, MenuGroupHeader, MenuItem, MenuList, MenuPopover, MenuTrigger,
  Radio, RadioGroup, Spinner, Switch, Text, Textarea, makeStyles, tokens,
} from '@fluentui/react-components';
import {
  AddRegular, ArrowDownRegular, ArrowDownloadRegular, ArrowLeftRegular, ArrowUpRegular, CheckmarkCircleFilled, CircleRegular, DeleteRegular, DismissCircleFilled,
  EditRegular, EyeRegular, FlashRegular, PlayRegular, SubtractCircleRegular,
} from '@fluentui/react-icons';
import { useAuth } from '../App.tsx';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Loading, Mono, ObjectPicker, OuPicker, Page, SelectField, TextField, useAsync, useUi } from '../components/common.tsx';
import { PasswordReveal } from '../components/dialogs.tsx';
import { macrosChanged } from '../components/QuickActions.tsx';
import { dnName, download, toCsv } from '../util.ts';

const useStyles = makeStyles({
  grid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(300px, 1fr))', gap: '16px' },
  step: { padding: '12px', background: tokens.colorNeutralBackground3, borderRadius: '6px', display: 'flex', flexDirection: 'column', gap: '10px' },
  row: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '12px', alignItems: 'start' },
});

// ------------------------------------------------------------------ shapes (macros.py / custommacros.py)
/** What a step's parameter or a field holds while editing. */
export type ParamValue = string | number | boolean | string[] | undefined;

/** A question the macro asks whoever runs it. */
export interface MacroField {
  key: string;
  label: string;
  type: string;
  required?: boolean;
  default?: string;
  choices?: string[];
  choicesText?: string;
  multiple?: boolean;
  help?: string;
  /** false once the person edited the key by hand: stop deriving it from the label. */
  auto?: boolean;
}

export interface MacroTarget {
  mode: string;
  kinds?: string[];
  multiple?: boolean;
  recursive?: boolean;
  ou?: string;
  group?: string;
  filter?: string;
}

export interface MacroStep {
  action: string;
  title?: string;
  params: Record<string, ParamValue>;
  when?: { field: string; op: string; value?: string };
  on_error?: 'stop' | 'continue';
}

export interface CustomMacro {
  id?: number;
  name: string;
  type: string;
  description: string;
  quick?: boolean;
  custom: { fields: MacroField[]; target: MacroTarget; steps: MacroStep[]; confirm?: string };
}

/** A step kind offered by the server (/api/macros/actions). */
interface ParamDef {
  key: string;
  label: string;
  kind: string;
  required?: boolean;
  default?: ParamValue;
  hint?: string;
  options?: string[];
}

interface ActionDef {
  id: string;
  label: string;
  group: string;
  perm?: string;
  target?: boolean;
  params: ParamDef[];
}

interface StepOutcome {
  label: string;
  state: 'ok' | 'failed' | 'skipped' | 'planned';
  detail?: string;
  secret?: string;
  output?: string;
  table?: { columns: string[]; rows: Record<string, string>[] };
}

interface RunResult {
  done: boolean;
  ok: boolean;
  results: { target?: string; name?: string; ok: boolean; steps: StepOutcome[] }[];
}

export const NEW_CUSTOM: CustomMacro = { name: '', type: 'custom', description: '', custom: { fields: [], target: { mode: 'none', kinds: ['user'], multiple: false }, steps: [], confirm: '' } };

// Starting points. Each is an ordinary custom macro that can be changed before saving.
export const EXAMPLES: CustomMacro[] = [
  { ...NEW_CUSTOM, name: 'Help desk: unlock and reset', description: 'Unlocks an account and gives it a new random password.',
    custom: { fields: [], target: { mode: 'ask', kinds: ['user'], multiple: false }, steps: [{ action: 'unlock', params: {} }, { action: 'reset_password', params: { must_change: true } }] } },
  { ...NEW_CUSTOM, name: 'Leave of absence', description: 'Disables accounts until people come back, and notes why.',
    custom: { fields: [{ key: 'reason', label: 'Reason', type: 'select', required: true, choices: ['Parental leave', 'Sick leave', 'Sabbatical'] }, { key: 'until', label: 'Back on', type: 'date', required: true }],
      target: { mode: 'ask', kinds: ['user'], multiple: true }, steps: [{ action: 'disable', params: {} }, { action: 'set_attribute', params: { attribute: 'description', mode: 'replace', value: '{reason} until {until} (set by {operator}, {date})' } }] } },
  { ...NEW_CUSTOM, name: 'New project', description: 'Creates an OU and a members group for a project.',
    custom: { fields: [{ key: 'project', label: 'Project name', type: 'text', required: true }, { key: 'where', label: 'Create it in', type: 'ou', required: true }], target: { mode: 'none', kinds: ['user'] },
      steps: [{ action: 'create_ou', params: { parent: '{where}', name: '{project}' } }, { action: 'create_group', params: { ou: '{where}', name: '{project} members', scope: 'global', description: 'Members of {project}' } }] } },
  { ...NEW_CUSTOM, name: 'Report: passwords that never expire', description: 'Lists enabled users whose password never expires.',
    custom: { fields: [], target: { mode: 'none', kinds: ['user'] }, steps: [{ action: 'find', params: { filter: '(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))', attributes: 'sAMAccountName, displayName, pwdLastSet, lastLogonTimestamp' } }] } },
  { ...NEW_CUSTOM, name: 'Check every DC', description: 'Runs a health check on all your Samba domain controllers.',
    custom: { fields: [], target: { mode: 'none', kinds: ['user'] }, steps: [{ action: 'command', title: 'Samba database check', params: { dc: 'all', command: 'samba -V; samba-tool dbcheck --cross-ncs 2>&1 | tail -n 3; df -h /var/lib/samba | tail -n 1' } }] } },
];
const copy = <T,>(x: T): T => JSON.parse(JSON.stringify(x));

// ================================================================== run
const INPUT_TYPE: Record<string, 'number' | 'date' | 'password'> = { number: 'number', date: 'date', password: 'password' };

function FieldInput({ f, value, onChange }: { f: MacroField; value: ParamValue; onChange: (v: ParamValue) => void }) {
  const label = f.label || f.key;
  if (f.type === 'checkbox') return <Checkbox label={label} checked={value === undefined ? ['true', 'yes', '1'].includes(String(f.default)) : !!value} onChange={(_, d) => onChange(!!d.checked)} />;
  if (f.type === 'select') return <SelectField label={label + (f.required ? ' *' : '')} value={String(value ?? f.default ?? '')} onChange={onChange} options={(f.choices || []).map((c) => ({ value: c, label: c }))} hint={f.help} />;
  if (f.type === 'multiline') return <Field label={label} required={f.required} hint={f.help}><Textarea rows={3} value={String(value ?? f.default ?? '')} onChange={(e) => onChange(e.target.value)} /></Field>;
  if (f.type === 'ou') return <OuPicker label={label} required={f.required} hint={f.help} value={value as string | undefined} onChange={onChange} />;
  if (['user', 'group', 'computer'].includes(f.type)) {
    return f.multiple
      ? <ObjectPicker label={label} required={f.required} hint={f.help} types={f.type} multiple value={(value as string[] | undefined) ?? []} onChange={onChange} />
      : <ObjectPicker label={label} required={f.required} hint={f.help} types={f.type} value={(value as string | undefined) ?? ''} onChange={onChange} />;
  }
  return <TextField label={label} required={f.required} hint={f.help} value={String(value ?? f.default ?? '')} onChange={onChange}
    type={INPUT_TYPE[f.type] || 'text'} autoComplete={f.type === 'password' ? 'new-password' : undefined} />;
}

const STATE: Record<StepOutcome['state'], React.ReactElement> = {
  ok: <CheckmarkCircleFilled color={tokens.colorPaletteGreenForeground1} />, failed: <DismissCircleFilled color={tokens.colorPaletteRedForeground1} />,
  skipped: <SubtractCircleRegular color={tokens.colorNeutralForeground4} />, planned: <CircleRegular color={tokens.colorNeutralForeground3} />,
};

function Results({ r }: { r: RunResult }) {
  const bad = r.results.filter((x) => !x.ok).length;
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">{r.done ? (r.ok ? 'Done' : `Finished with ${bad} problem${bad === 1 ? '' : 's'}`) : `Preview: nothing has been changed${r.results[0]?.target ? ` · ${r.results.length} object${r.results.length === 1 ? '' : 's'}` : ''}`}</Text>} />
      {r.results.length === 0 && <Text>Nothing matches, so there's nothing to do.</Text>}
      {r.results.map((t, i) => (
        <div key={t.target || i} style={{ display: 'flex', flexDirection: 'column', gap: 6, padding: '6px 0', borderTop: i ? `1px solid ${tokens.colorNeutralStroke3}` : undefined }}>
          {t.target && <Text weight="semibold">{t.name} <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>{t.target}</Text></Text>}
          {t.steps.map((s, j) => (
            <div key={j} style={{ display: 'grid', gridTemplateColumns: '20px 1fr', gap: 8 }}>
              <span style={{ paddingTop: 2 }}>{STATE[s.state]}</span>
              <div style={{ minWidth: 0 }}>
                <Text>{s.label}</Text>
                {s.detail && <Text size={200} block style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', color: s.state === 'failed' ? tokens.colorPaletteRedForeground1 : tokens.colorNeutralForeground3 }}>{s.detail}</Text>}
                {s.secret && <PasswordReveal password={s.secret} />}
                {s.output && <Mono maxHeight={260}>{s.output}</Mono>}
                {s.table && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 6 }}>
                    <DataTable compact rows={s.table.rows} getKey={(x) => x.dn} pageSize={50} columns={s.table.columns.map((c) => ({ key: c, label: c }))} empty="Nothing found" />
                    {s.table.rows.length > 0 && <div><Button size="small" icon={<ArrowDownloadRegular />} onClick={() => s.table && download('report.csv', toCsv(s.table.rows, [...s.table.columns, 'dn'].map((c) => ({ key: c, label: c }))))}>Export CSV</Button></div>}
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      ))}
    </Card>
  );
}

function RunMacro({ macro, onBack, onEdit }: { macro: CustomMacro; onBack: () => void; onEdit: (() => void) | null }) {
  const c = macro.custom;
  const [values, setValues] = useState<Record<string, ParamValue>>({});
  const [targets, setTargets] = useState<string[]>([]);
  const [result, setResult] = useState<RunResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { confirm } = useUi();
  const t: MacroTarget = c.target || { mode: 'none' };
  const kinds = (t.kinds || ['user']).join(',');
  const run = async (dry: boolean) => {
    if (!dry && !(await confirm({ title: `Run “${macro.name}”?`, message: c.confirm || `Runs ${c.steps.length} step${c.steps.length === 1 ? '' : 's'}${t.mode === 'ask' ? ` on ${targets.map(dnName).join(', ')}` : t.mode === 'none' ? '' : ' on everything the macro is set to work on. Preview first if you aren\'t sure'}.`, confirmLabel: 'Run', danger: c.steps.some((s) => s.action === 'delete') }))) return;
    setBusy(true); setError(null); setResult(null);
    try { setResult(await api.post<RunResult>(`/api/macros/${macro.id}/run`, { values, targets, dry_run: dry })); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  const filled = (v: ParamValue) => (Array.isArray(v) || typeof v === 'string' ? v.length > 0 : v !== undefined && v !== false);
  const missing = c.fields.some((f) => f.required && f.type !== 'checkbox' && !(filled(values[f.key]) || f.default)) || (t.mode === 'ask' && !targets.length);
  return (
    <Page title={macro.name} description={macro.description}
      commands={[{ label: 'All custom macros', icon: <ArrowLeftRegular />, onClick: onBack }, !!onEdit && { label: 'Edit', icon: <EditRegular />, onClick: onEdit }]}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 14, maxWidth: 820 }}>
        {t.mode === 'ask' && (
          t.multiple
            ? <ObjectPicker label="Run it on" required types={kinds} multiple value={targets} onChange={(x) => { setTargets(x); setResult(null); }} />
            : <ObjectPicker label="Run it on (one)" required types={kinds} value={targets[0] || ''} onChange={(x) => { setTargets(x ? [x] : []); setResult(null); }} />
        )}
        {t.mode === 'ou' && <Info>Runs on {(t.kinds || []).map((k) => `${k}s`).join(' and ')} in {dnName(t.ou)}.</Info>}
        {t.mode === 'group' && <Info>Runs on the members of {dnName(t.group)}.</Info>}
        {t.mode === 'filter' && <Info>Runs on everything that matches <code>{t.filter}</code>.</Info>}
        {c.fields.map((f) => <FieldInput key={f.key} f={f} value={values[f.key]} onChange={(x) => { setValues((v) => ({ ...v, [f.key]: x })); if (result && !result.done) setResult(null); }} />)}
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Button icon={<EyeRegular />} disabled={busy || missing} onClick={() => run(true)}>Preview</Button>
          <Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <PlayRegular />} disabled={busy || missing} onClick={() => run(false)}>{busy ? 'Working…' : 'Run'}</Button>
        </div>
      </div>
      <ErrorBar error={error} />
      {result && <Results r={result} />}
    </Page>
  );
}

// ================================================================== edit
/** A directory object in a step: always the same one, or whatever the operator picks in one of the macro's fields. */
const FIELD_TYPE_OF_PARAM: Record<string, string> = { ou: 'ou', groups: 'group', gpo: 'gpo' };

interface ParamProps {
  p: ParamDef;
  value: ParamValue;
  onChange: (v: ParamValue) => void;
  fields: MacroField[];
}

function DnParam({ p, value, onChange, fields }: ParamProps) {
  const type = FIELD_TYPE_OF_PARAM[p.kind];
  const multi = p.kind === 'groups';
  const usable = fields.filter((f) => f.type === type);
  const first = multi ? ((value as string[] | undefined) || [])[0] : value;
  const asked = typeof first === 'string' && /^\{[\w.-]+\}$/.test(first);
  type Gpo = { dn: string; name: string };
  const gpos = useAsync<Gpo[] | { gpos: Gpo[] } | null>(() => (p.kind === 'gpo' ? api.get('/api/gpo') : Promise.resolve(null)), [p.kind]);
  const put = (x: string | string[]) => onChange(multi ? (Array.isArray(x) ? x : [x]) : x);
  const label = p.label + (p.required ? ' *' : '');
  const list: Gpo[] = Array.isArray(gpos.data) ? gpos.data : gpos.data?.gpos || [];
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
      {asked ? <SelectField label={label} value={String(first)} onChange={put} options={usable.map((f) => ({ value: `{${f.key}}`, label: `Asked: ${f.label || f.key}` }))} />
        : p.kind === 'ou' ? <OuPicker label={label} value={value as string | undefined} onChange={onChange} hint={p.hint} />
          : p.kind === 'gpo' ? <SelectField label={label} value={String(value || '')} onChange={onChange} options={list.map((g) => ({ value: g.dn, label: g.name }))} />
            : <ObjectPicker label={label} types="group" multiple value={(value as string[] | undefined) || []} onChange={onChange} hint={p.hint} />}
      {usable.length > 0 && <Checkbox label="Ask when it runs" checked={asked} onChange={(_, d) => put(!!d.checked ? `{${usable[0].key}}` : multi ? [] : '')} />}
    </div>
  );
}

function ParamInput({ p, value, onChange, fields, dcs }: ParamProps & { dcs: { id: number; name: string }[] }) {
  const label = p.label + (p.required ? ' *' : '');
  if (['ou', 'groups', 'gpo'].includes(p.kind)) return <DnParam p={p} value={value} onChange={onChange} fields={fields} />;
  if (p.kind === 'bool') return <Checkbox label={label} checked={!!(value ?? p.default ?? false)} onChange={(_, d) => onChange(!!d.checked)} />;
  if (p.kind === 'select') return <SelectField label={label} value={String(value ?? p.default ?? '')} onChange={onChange} options={(p.options || []).map((o) => ({ value: o, label: o }))} hint={p.hint} />;
  if (p.kind === 'dc') return <SelectField label={label} value={String(value ?? p.default)} onChange={onChange} options={[{ value: 'current', label: 'The DC you\'re connected to' }, { value: 'all', label: 'Every DC with SSH' }, ...dcs.map((d) => ({ value: String(d.id), label: d.name }))]} />;
  if (p.kind === 'command' || p.kind === 'textarea') return <Field label={label} hint={p.hint} style={{ gridColumn: '1 / -1' }}><Textarea rows={4} value={String(value || '')} onChange={(e) => onChange(e.target.value)} textarea={{ spellCheck: false, style: { fontFamily: 'Cascadia Code, Consolas, monospace', fontSize: 12 } }} /></Field>;
  return <TextField label={label} value={String(value ?? p.default ?? '')} onChange={onChange} hint={p.hint} />;
}

function Editor({ initial, onBack, onSaved }: { initial: CustomMacro; onBack: () => void; onSaved: (m: CustomMacro) => void }) {
  const s = useStyles();
  const { me } = useAuth();
  const reg = useAsync(() => api.get<{ actions: ActionDef[]; dcs: { id: number; name: string }[] }>('/api/macros/actions'), []);
  const [m, setM] = useState(() => copy(initial));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { notify } = useUi();
  const c = m.custom;
  const setC = (patch: Partial<CustomMacro['custom']>) => setM((p) => ({ ...p, custom: { ...p.custom, ...patch } }));
  const t = c.target;
  const setT = (patch: Partial<MacroTarget>) => setC({ target: { ...t, ...patch } });
  const actions = reg.data?.actions || [];
  const byId = Object.fromEntries(actions.map((a) => [a.id, a]));
  const allowed = (a: ActionDef) => !a.perm || (me.permissions || []).includes(a.perm);
  const groups = [...new Set(actions.map((a) => a.group))];
  const setField = (i: number, patch: Partial<MacroField>) => setC({ fields: c.fields.map((f, j) => (j === i ? { ...f, ...patch } : f)) });
  const setStep = (i: number, patch: Partial<MacroStep>) => setC({ steps: c.steps.map((x, j) => (j === i ? { ...x, ...patch } : x)) });
  const setParam = (i: number, k: string, v: ParamValue) => setStep(i, { params: { ...c.steps[i].params, [k]: v } });
  const moveStep = (i: number, d: number) => { const l = [...c.steps]; const [x] = l.splice(i, 1); l.splice(i + d, 0, x); setC({ steps: l }); };
  const addStep = (a: ActionDef) => setC({ steps: [...c.steps, { action: a.id, params: Object.fromEntries(a.params.filter((p) => p.default !== undefined).map((p) => [p.key, p.default])) }] });
  const keyFor = (label: string) => { const base = label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^[^a-z]+|_+$/g, '').slice(0, 24) || 'field'; let k = base; let n = 2; while (c.fields.some((f) => f.key === k)) k = `${base}${n++}`; return k; };
  const save = async () => {
    setBusy(true); setError(null);
    try { const r = await api.post<{ id: number }>('/api/macros', m); notify.success('Macro saved'); macrosChanged(); onSaved({ ...m, id: r.id }); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  const placeholders = [...c.fields.map((f) => `{${f.key}}`), ...(t.mode !== 'none' || c.steps.some((x) => x.action.startsWith('create_')) ? ['{target.sAMAccountName}', '{target.displayName}', '{target.mail}'] : []), '{date}', '{operator}', '{domain}'];
  return (
    <Page title={m.id ? `Edit: ${initial.name}` : 'New macro'} description="Decide what to ask, what to work on, and which steps to run, in order."
      commands={[{ label: 'Back', icon: <ArrowLeftRegular />, onClick: onBack }]}
      actions={<Button appearance="primary" disabled={busy || !m.name.trim() || !c.steps.length} onClick={save}>{busy ? 'Saving…' : 'Save'}</Button>}>
      <ErrorBar error={error || reg.error} title="Not saved" />
      {!reg.data ? <Loading /> : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16, maxWidth: 1000 }}>
          <Card>
            <div className={s.row}>
              <TextField label="Name" required value={m.name} onChange={(x) => setM({ ...m, name: x })} placeholder="Leave of absence" />
              <TextField label="Description" value={m.description} onChange={(x) => setM({ ...m, description: x })} />
            </div>
            <Switch label="Show in quick actions" checked={!!m.quick} onChange={(_, d) => setM({ ...m, quick: !!d.checked })} />
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">1. What does it ask?</Text>} description="Optional. Filled in by whoever runs the macro."
              action={<Button size="small" icon={<AddRegular />} onClick={() => setC({ fields: [...c.fields, { key: keyFor('field'), label: '', type: 'text', required: false }] })}>Add a field</Button>} />
            {c.fields.map((f, i) => (
              <div key={i} className={s.step}>
                <div className={s.row}>
                  <TextField label="Question" value={f.label} placeholder="Reason" onChange={(x) => setField(i, { label: x, ...(f.auto === false ? {} : { key: keyFor(x) === f.key || !x ? f.key : keyFor(x) }) })} onBlur={() => setField(i, { auto: false })} />
                  <SelectField label="Type" value={f.type} onChange={(x) => setField(i, { type: x, default: '' })} options={[['text', 'Text'], ['multiline', 'Long text'], ['number', 'Number'], ['date', 'Date'], ['checkbox', 'Yes / no'], ['select', 'One of a list'], ['password', 'Password'], ['user', 'A user'], ['group', 'A group'], ['computer', 'A computer'], ['ou', 'An OU']].map(([value, label]) => ({ value, label }))} />
                  <TextField label="Use it in steps as" value={`{${f.key}}`} onChange={(x) => setField(i, { key: x.replace(/[{}\s]/g, ''), auto: false })} />
                  {!['user', 'group', 'computer', 'ou', 'password'].includes(f.type) && <TextField label="If left empty" value={f.default || ''} onChange={(x) => setField(i, { default: x })} />}
                  {f.type === 'select' && <TextField label="Choices, separated by commas" value={f.choicesText ?? (f.choices || []).join(', ')} onChange={(x) => setField(i, { choicesText: x, choices: x.split(',').map((y) => y.trim()).filter(Boolean) })} />}
                </div>
                <div style={{ display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap' }}>
                  <Checkbox label="Required" checked={!!f.required} onChange={(_, d) => setField(i, { required: !!d.checked })} />
                  {f.type === 'group' && <Checkbox label="More than one" checked={!!f.multiple} onChange={(_, d) => setField(i, { multiple: !!d.checked })} />}
                  <div style={{ flex: 1 }} />
                  <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => setC({ fields: c.fields.filter((_, j) => j !== i) })}>Remove</Button>
                </div>
              </div>
            ))}
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">2. What does it work on?</Text>} description="The steps run once for each of these." />
            <RadioGroup value={t.mode} onChange={(_, d) => setT({ mode: d.value })}>
              <Radio value="none" label="Nothing in particular (it creates things, reports, or runs commands)" />
              <Radio value="ask" label="Whatever the person running it picks" />
              <Radio value="ou" label="Everything in an OU" />
              <Radio value="group" label="The members of a group" />
              <Radio value="filter" label="Everything matching an LDAP filter" />
            </RadioGroup>
            {t.mode !== 'none' && (
              <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
                {['user', 'computer', 'group'].map((k) => <Checkbox key={k} label={`${k[0].toUpperCase()}${k.slice(1)}s`} checked={(t.kinds || []).includes(k)} onChange={(_, d) => setT({ kinds: !!d.checked ? [...(t.kinds || []), k] : (t.kinds || []).filter((x) => x !== k) })} />)}
                {t.mode === 'ask' && <Checkbox label="Allow picking several" checked={!!t.multiple} onChange={(_, d) => setT({ multiple: !!d.checked })} />}
                {t.mode === 'ou' && <Checkbox label="Including OUs inside it" checked={t.recursive !== false} onChange={(_, d) => setT({ recursive: !!d.checked })} />}
                {t.mode === 'group' && <Checkbox label="Including nested groups" checked={!!t.recursive} onChange={(_, d) => setT({ recursive: !!d.checked })} />}
              </div>
            )}
            {t.mode === 'ou' && <OuPicker label="OU" value={t.ou} onChange={(x) => setT({ ou: x })} required />}
            {t.mode === 'group' && <ObjectPicker label="Group" types="group" value={t.group} onChange={(x) => setT({ group: x })} required />}
            {t.mode === 'filter' && <TextField label="LDAP filter" value={t.filter} onChange={(x) => setT({ filter: x })} placeholder="(department=Sales)" hint="Fields work here too, for example (department={dept})" />}
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">3. Steps</Text>} description="Run from top to bottom."
              action={(
                <Menu>
                  <MenuTrigger><Button size="small" appearance="primary" icon={<AddRegular />}>Add a step</Button></MenuTrigger>
                  <MenuPopover style={{ maxHeight: 420, overflowY: 'auto' }}><MenuList>
                    {groups.map((g) => (
                      <MenuGroup key={g}>
                        <MenuGroupHeader>{g}</MenuGroupHeader>
                        {actions.filter((a) => a.group === g).map((a) => <MenuItem key={a.id} disabled={!allowed(a)} onClick={() => addStep(a)}>{a.label}</MenuItem>)}
                      </MenuGroup>
                    ))}
                  </MenuList></MenuPopover>
                </Menu>
              )} />
            <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Texts can contain: {placeholders.map((p, i) => <React.Fragment key={p}>{i > 0 && ' '}<code>{p}</code></React.Fragment>)}. Any attribute works as <code>{'{target.department}'}</code>, and filters such as <code>{'{field|lower}'}</code>.</Text>
            {c.steps.length === 0 && <Text>No steps yet.</Text>}
            {c.steps.map((st, i) => {
              const a = byId[st.action];
              if (!a) return null;
              return (
                <div key={i} className={s.step}>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                    <Badge appearance="filled" shape="circular">{i + 1}</Badge>
                    <Text weight="semibold">{a.label}</Text>
                    {a.target && t.mode === 'none' && !c.steps.slice(0, i).some((x) => x.action.startsWith('create_')) && <Badge appearance="tint" color="danger">needs something to work on</Badge>}
                    <div style={{ flex: 1 }} />
                    <Button size="small" appearance="subtle" icon={<ArrowUpRegular />} aria-label="Move up" disabled={i === 0} onClick={() => moveStep(i, -1)} />
                    <Button size="small" appearance="subtle" icon={<ArrowDownRegular />} aria-label="Move down" disabled={i === c.steps.length - 1} onClick={() => moveStep(i, 1)} />
                    <Button size="small" appearance="subtle" icon={<DeleteRegular />} aria-label="Remove step" onClick={() => setC({ steps: c.steps.filter((_, j) => j !== i) })} />
                  </div>
                  {a.params.length > 0 && <div className={s.row}>{a.params.map((p) => <ParamInput key={p.key} p={p} value={st.params?.[p.key]} onChange={(x) => setParam(i, p.key, x)} fields={c.fields} dcs={reg.data?.dcs || []} />)}</div>}
                  <div style={{ display: 'flex', gap: 12, alignItems: 'flex-end', flexWrap: 'wrap' }}>
                    {c.fields.length > 0 && (
                      <>
                        <div style={{ minWidth: 200 }}><SelectField label="Run it" value={st.when?.field || ''} onChange={(x) => setStep(i, { when: x ? { op: 'filled', ...st.when, field: x } : undefined })}
                          options={[{ value: '', label: 'Always' }, ...c.fields.map((f) => ({ value: f.key, label: `Only if “${f.label || f.key}”` }))]} /></div>
                        {st.when?.field && <div style={{ minWidth: 150 }}><SelectField label="Condition" value={st.when.op} onChange={(x) => st.when && setStep(i, { when: { ...st.when, op: x } })} options={[['filled', 'is filled in / yes'], ['empty', 'is empty / no'], ['is', 'is'], ['isnot', 'is not']].map(([value, label]) => ({ value, label }))} /></div>}
                        {st.when?.field && ['is', 'isnot'].includes(st.when.op) && <TextField label="Value" value={st.when.value || ''} onChange={(x) => st.when && setStep(i, { when: { ...st.when, value: x } })} />}
                      </>
                    )}
                    <Checkbox label="If it fails, carry on with the next step" checked={st.on_error === 'continue'} onChange={(_, d) => setStep(i, { on_error: !!d.checked ? 'continue' : 'stop' })} />
                  </div>
                </div>
              );
            })}
          </Card>
        </div>
      )}
    </Page>
  );
}

// ================================================================== list
export default function CustomMacros() {
  const s = useStyles();
  const nav = useNavigate();
  const [params] = useSearchParams();
  const { me } = useAuth();
  const canEdit = (me.permissions || []).includes('macros.manage');
  const q = useAsync(() => api.get<CustomMacro[]>('/api/macros'), []);
  const [edit, setEdit] = useState<CustomMacro | null>(null);
  const [runId, setRunId] = useState<number | null>(null);
  const { notify, confirm } = useUi();
  const list = useMemo(() => (q.data || []).filter((m) => m.type === 'custom'), [q.data]);
  useEffect(() => { // Manage macros links here with ?edit=<id> or ?new=1, quick actions with ?run=<id>
    const go = Number(params.get('run'));
    if (go && list.some((x) => x.id === go)) { setEdit(null); setRunId(go); nav('/macros/custom', { replace: true }); }
    if (params.get('new')) { setEdit(copy(NEW_CUSTOM)); nav('/macros/custom', { replace: true }); }
    const id = Number(params.get('edit'));
    const m = id && list.find((x) => x.id === id);
    if (m) { setEdit(copy(m)); nav('/macros/custom', { replace: true }); }
  }, [params, list, nav]);
  const del = async (m: CustomMacro) => {
    if (!(await confirm({ title: 'Delete macro', message: `Delete “${m.name}”?`, danger: true, confirmLabel: 'Delete' }))) return;
    try { await api.del(`/api/macros/${m.id}`); q.reload(); macrosChanged(); } catch (e) { notify.error(e); }
  };
  if (edit) return <Editor key={edit.id || 'new'} initial={edit} onBack={() => setEdit(null)} onSaved={(m) => { setEdit(null); q.reload(); setRunId(m.id ?? null); }} />;
  const running = list.find((m) => m.id === runId);
  if (running) return <RunMacro key={running.id} macro={running} onBack={() => setRunId(null)} onEdit={canEdit ? () => setEdit(copy(running)) : null} />;
  return (
    <Page title="Custom macros" description="Your own macros, built from steps: change accounts, create things, run commands, send messages, make reports."
      commands={canEdit ? [{ label: 'New macro', icon: <AddRegular />, onClick: () => setEdit(copy(NEW_CUSTOM)) }] : undefined}>
      <ErrorBar error={q.error} />
      {q.loading && !q.data && <Loading />}
      {q.data && list.length === 0 && <Info title="None yet">{canEdit ? 'Start from an example below, or from scratch with New macro.' : 'Ask someone who may edit macros to make one.'}</Info>}
      <div className={s.grid}>
        {list.map((m) => (
          <Card key={m.id}>
            <CardHeader image={<FlashRegular fontSize={22} />} header={<Text weight="semibold">{m.name}</Text>} description={`${m.custom.steps.length} step${m.custom.steps.length === 1 ? '' : 's'}`} />
            <Text style={{ flex: 1 }}>{m.description}</Text>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              <Button appearance="primary" size="small" icon={<PlayRegular />} onClick={() => setRunId(m.id ?? null)}>Open</Button>
              {canEdit && <Button size="small" icon={<EditRegular />} onClick={() => setEdit(copy(m))}>Edit</Button>}
              {canEdit && <Button size="small" appearance="subtle" icon={<DeleteRegular />} aria-label={`Delete ${m.name}`} onClick={() => del(m)} />}
            </div>
          </Card>
        ))}
      </div>
      {canEdit && (
        <>
          <Text weight="semibold" size={400} style={{ marginTop: 12 }}>Start from an example</Text>
          <div className={s.grid}>
            {EXAMPLES.map((m) => (
              <Card key={m.name} appearance="outline">
                <CardHeader header={<Text weight="semibold">{m.name}</Text>} />
                <Text style={{ flex: 1 }}>{m.description}</Text>
                <div><Button size="small" onClick={() => setEdit(copy(m))}>Use this</Button></div>
              </Card>
            ))}
          </div>
        </>
      )}
    </Page>
  );
}
