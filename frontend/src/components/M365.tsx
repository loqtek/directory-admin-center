import React, { useEffect, useState } from 'react';
import { Badge, Button, Card, CardHeader, Checkbox, Field, Radio, RadioGroup, Text, tokens } from '@fluentui/react-components';
import { KeyRegular, PersonAddRegular, ProhibitedRegular, CheckmarkRegular, SignOutRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { CommandBar, ErrorBar, Info, KeyValues, Loading, SelectField, SimpleDialog, StatusBadge, TextField, useAsync, useUi } from './common.tsx';
import { PasswordReveal } from './dialogs.tsx';
import { first, fmtDate } from '../util.ts';
import type { DirEntry } from '../types.ts';

// ------------------------------------------------------------------ API shapes
export interface MsLicence {
  id: string;
  name: string;
  total: number;
  used: number;
  available: number;
  usable: boolean;
  /** Includes Exchange Online, so the account gets a mailbox. */
  mailbox: boolean;
}

/** /api/m365/options */
export interface MsOptions {
  org: string;
  /** Entra Connect syncs an on-premises AD into this tenant. */
  synced: boolean;
  usage_location: string;
  domains: { name: string; default: boolean; federated: boolean; email: boolean }[];
  licences: MsLicence[];
}

export interface MsUser {
  id: string;
  displayName: string;
  givenName: string;
  surname: string;
  userPrincipalName: string;
  mail: string;
  jobTitle: string;
  department: string;
  officeLocation: string;
  usageLocation: string;
  createdDateTime: string;
  enabled: boolean;
  synced: boolean;
  guest: boolean;
  licences: { id: string; name: string }[];
}

/** The outcome of creating the Microsoft account. */
export interface MsCreated {
  ok: boolean;
  address: string;
  error?: string;
  password?: string | null;
  licences: string[];
  warnings: string[];
}

/** What the form edits. An empty `local` follows the suggestion. */
export interface MsDraft {
  local: string;
  domain: string;
  licences: string[];
  usageLocation: string;
}
export const MS_EMPTY: MsDraft = { local: '', domain: '', licences: [], usageLocation: '' };

const grid: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12, alignItems: 'start' };
const muted: React.CSSProperties = { color: tokens.colorNeutralForeground3 };

export const useMsOptions = (on = true) => useAsync<MsOptions | null>(() => (on ? api.get<MsOptions>('/api/m365/options') : null), [on]);
const usableDomains = (o: MsOptions) => o.domains.filter((d) => !d.federated);
const domainOf = (o: MsOptions, d: MsDraft) => d.domain || (usableDomains(o).find((x) => x.default) || usableDomains(o).find((x) => x.email) || usableDomains(o)[0])?.name || '';

/** The request body for a draft; `suggested` is the part before the @ when none was typed. */
export const msBody = (o: MsOptions, d: MsDraft, suggested: string) => ({
  address: `${d.local.trim() || suggested}@${domainOf(o, d)}`, licences: d.licences, usageLocation: d.usageLocation || o.usage_location,
});

/** first.last in plain letters, for a suggested address. */
export const suggestAddress = (given: string, sn: string, fallback = '') => {
  const clean = (s: string) => s.normalize('NFKD').replace(/[^A-Za-z0-9-]/g, '').toLowerCase();
  return [clean(given), clean(sn)].filter(Boolean).join('.') || fallback.toLowerCase();
};

// ------------------------------------------------------------------ licences, address and location
export function LicencePicker({ o, value, onChange, owned = [] }: { o: MsOptions; value: string[]; onChange: (v: string[]) => void; owned?: string[] }) {
  return (
    <Field label="Licences">
      <div>
        {o.licences.map((l) => {
          const none = !l.usable || (l.available < 1 && !owned.includes(l.id));
          return (
            <div key={l.id}><Checkbox checked={value.includes(l.id)} disabled={none && !value.includes(l.id)} onChange={(_, d) => onChange(d.checked ? [...value, l.id] : value.filter((x) => x !== l.id))}
              label={<span>{l.name}<Text size={200} style={muted}> · {none ? 'none left' : `${l.available} of ${l.total} left`}{l.mailbox ? ' · mailbox' : ''}</Text></span>} /></div>
          );
        })}
        {!o.licences.length && <Text style={muted}>This tenant has no licences</Text>}
      </div>
    </Field>
  );
}

export function MsFields({ o, v, onChange, suggested }: { o: MsOptions; v: MsDraft; onChange: (v: MsDraft) => void; suggested: string }) {
  const mailbox = v.licences.some((id) => o.licences.find((l) => l.id === id)?.mailbox);
  return (
    <>
      <div style={grid}>
        <TextField label="Email address" value={v.local} onChange={(x) => onChange({ ...v, local: x.replace(/@.*$/, '') })} placeholder={suggested || 'first.last'} hint="Also the Microsoft sign-in name" />
        <SelectField label="Domain" value={domainOf(o, v)} onChange={(x) => onChange({ ...v, domain: x })} options={usableDomains(o).map((d) => ({ value: d.name, label: `@${d.name}` }))} />
        <TextField label="Usage location" value={v.usageLocation || o.usage_location} onChange={(x) => onChange({ ...v, usageLocation: x.toUpperCase() })} maxLength={2} placeholder="US" hint="The person's country. Needed for licences" />
      </div>
      <LicencePicker o={o} value={v.licences} onChange={(x) => onChange({ ...v, licences: x })} />
      {!mailbox && <Info>Choose a licence marked “mailbox” to give them email. Without one, the account can sign in but has no mailbox.</Info>}
    </>
  );
}

/** What happened with the Microsoft account, after creating a user. */
export function MsOutcome({ r, onRetry, busy }: { r: MsCreated; onRetry?: () => void; busy?: boolean }) {
  if (!r.ok) {
    return (
      <Info intent="error" title="The Microsoft 365 account wasn't created">
        {r.error} The AD user exists and can be used. {onRetry && <Button size="small" disabled={busy} onClick={onRetry}>{busy ? 'Trying…' : 'Try again'}</Button>}
      </Info>
    );
  }
  return (
    <>
      <Info intent="success" title="Microsoft 365 account created">{r.address}{r.licences.length ? ` · ${r.licences.join(', ')}. A new mailbox can take a few minutes to appear.` : ''}</Info>
      <PasswordReveal password={r.password} label="Temporary Microsoft password" />
      {r.warnings.length > 0 && <Info intent="warning" title="Microsoft 365">{r.warnings.join('. ')}</Info>}
    </>
  );
}

// ------------------------------------------------------------------ create one on its own
export function NewMsUserDialog({ onClose, onDone, forUser }: { onClose: () => void; onDone: () => void; forUser?: DirEntry }) {
  const opts = useMsOptions();
  const of = (a: string) => (forUser ? String(first(forUser, a) || '') : '');
  const [u, setU] = useState({ givenName: of('givenName'), surname: of('sn'), displayName: of('displayName'), jobTitle: of('title'), department: of('department') });
  const [v, setV] = useState<MsDraft>(MS_EMPTY);
  const [mustChange, setMustChange] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<MsCreated | null>(null);
  const o = opts.data;
  // an AD user's own email address comes first, if its domain is in this tenant
  const [mailLocal, mailDomain] = of('mail').toLowerCase().split('@');
  const known = !!o && usableDomains(o).some((d) => d.name === mailDomain);
  const draft = { ...v, domain: v.domain || (known ? mailDomain : '') };
  const suggested = known ? mailLocal : suggestAddress(u.givenName, u.surname, of('sAMAccountName'));
  const set = (k: keyof typeof u) => (x: string) => setU((p) => ({ ...p, [k]: x }));
  const run = async () => {
    if (!o) return;
    setBusy(true); setError(null);
    try {
      setDone(await api.post<MsCreated>('/api/m365/users', { ...u, displayName: u.displayName || `${u.givenName} ${u.surname}`.trim(), ...msBody(o, draft, suggested), must_change: mustChange, dn: forUser?.dn || '' }));
      onDone();
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open wide title={forUser ? `Microsoft 365 account for ${u.displayName || of('name')}` : 'Add a Microsoft 365 user'} onClose={onClose}
      actions={done ? <Button appearance="primary" onClick={onClose}>Done</Button>
        : <><Button appearance="primary" disabled={busy || !o || !(v.local || suggested)} onClick={run}>{busy ? 'Creating…' : 'Create account'}</Button><Button onClick={onClose}>Cancel</Button></>}>
      <ErrorBar error={opts.error} />
      {opts.loading && !o && <Loading />}
      {done ? <MsOutcome r={done} /> : o && (
        <>
          <div style={grid}>
            <TextField label="First name" value={u.givenName} onChange={set('givenName')} />
            <TextField label="Last name" value={u.surname} onChange={set('surname')} />
            <TextField label="Display name" value={u.displayName} onChange={set('displayName')} placeholder={`${u.givenName} ${u.surname}`.trim()} />
            <TextField label="Job title" value={u.jobTitle} onChange={set('jobTitle')} />
            <TextField label="Department" value={u.department} onChange={set('department')} />
          </div>
          <MsFields o={o} v={draft} onChange={setV} suggested={suggested} />
          <Checkbox label="Require password change at first sign-in" checked={mustChange} onChange={(_, d) => setMustChange(!!d.checked)} />
          <Text size={200} style={muted}>A temporary password is made up and shown once.</Text>
          <ErrorBar error={error} />
        </>
      )}
    </SimpleDialog>
  );
}

// ------------------------------------------------------------------ one account
function MsPasswordDialog({ u, onClose }: { u: MsUser; onClose: () => void }) {
  const [gen, setGen] = useState(true);
  const [pw, setPw] = useState('');
  const [must, setMust] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<{ password: string | null } | null>(null);
  const run = async () => {
    setBusy(true); setError(null);
    try { setDone(await api.post(`/api/m365/users/${u.id}/password`, { password: gen ? '' : pw, must_change: must })); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open title={`Reset the Microsoft password of ${u.displayName}`} onClose={onClose}
      actions={done ? <Button appearance="primary" onClick={onClose}>Done</Button> : <><Button appearance="primary" disabled={busy || (!gen && pw.length < 8)} onClick={run}>Reset</Button><Button onClick={onClose}>Cancel</Button></>}>
      {done ? <>{done.password ? <PasswordReveal password={done.password} label="Temporary Microsoft password" /> : <Info intent="success">Password changed.</Info>}</> : (
        <>
          <Text>This is the password for Microsoft 365 and email. The one for your AD domain stays as it is.</Text>
          <RadioGroup value={gen ? 'g' : 'm'} onChange={(_, d) => setGen(d.value === 'g')}><Radio value="g" label="Make up a password" /><Radio value="m" label="Let me choose" /></RadioGroup>
          {!gen && <TextField label="Password" type="password" value={pw} onChange={setPw} autoComplete="new-password" hint="At least 8 characters" />}
          <Checkbox label="Require password change at next sign-in" checked={must} onChange={(_, d) => setMust(!!d.checked)} />
          <ErrorBar error={error} />
        </>
      )}
    </SimpleDialog>
  );
}

const EDIT: [keyof MsUser, string][] = [['displayName', 'Display name'], ['givenName', 'First name'], ['surname', 'Last name'], ['jobTitle', 'Job title'], ['department', 'Department'], ['officeLocation', 'Office'], ['usageLocation', 'Usage location']];

export function MsAccountView({ id, onChanged }: { id: string; onChanged?: () => void }) {
  const q = useAsync(() => api.get<MsUser>(`/api/m365/users/${id}`), [id]);
  const opts = useMsOptions();
  const [form, setForm] = useState<Partial<Record<keyof MsUser, string>>>({});
  const [lic, setLic] = useState<string[]>([]);
  const [reset, setReset] = useState(false);
  const [busy, setBusy] = useState(false);
  const { notify, confirm } = useUi();
  const u = q.data;
  useEffect(() => { if (u) { setForm({}); setLic(u.licences.map((l) => l.id)); } }, [u]);
  if (q.error) return <ErrorBar error={q.error} />;
  if (!u) return <Loading />;
  const act = async (fn: () => Promise<{ warnings?: string[] }>, ok: string) => {
    setBusy(true);
    try { const r = await fn(); notify.success(ok, (r.warnings || []).join(' ')); q.reload(); opts.reload(); onChanged?.(); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const block = async () => {
    if (u.enabled && !(await confirm({ title: `Block ${u.displayName}`, danger: true, confirmLabel: 'Block sign-in', message: 'They are signed out of Microsoft 365 and can\'t read their email until you allow it again. Mail keeps arriving. Their AD account isn\'t changed.' }))) return;
    act(() => api.post(`/api/m365/users/${id}/block`, { blocked: u.enabled }), u.enabled ? 'Sign-in blocked' : 'Sign-in allowed');
  };
  const had = u.licences.map((l) => l.id);
  const add = lic.filter((x) => !had.includes(x));
  const remove = had.filter((x) => !lic.includes(x));
  const saveLic = async () => {
    const losing = remove.some((x) => opts.data?.licences.find((l) => l.id === x)?.mailbox) && !lic.some((x) => opts.data?.licences.find((l) => l.id === x)?.mailbox);
    if (losing && !(await confirm({ title: 'Remove their mailbox licence', danger: true, confirmLabel: 'Remove', message: `${u.displayName} loses their mailbox. Microsoft deletes its contents after about 30 days, unless you assign the licence again before that.` }))) return;
    act(() => api.post(`/api/m365/users/${id}/licences`, { add, remove }), 'Licences saved');
  };
  const dirty = Object.keys(form).length > 0;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <CommandBar items={[
        !u.synced && { label: 'Reset password', icon: <KeyRegular />, onClick: () => setReset(true) },
        !u.synced && { label: u.enabled ? 'Block sign-in' : 'Allow sign-in', icon: u.enabled ? <ProhibitedRegular /> : <CheckmarkRegular />, onClick: block },
        { label: 'Sign out everywhere', icon: <SignOutRegular />, onClick: () => act(() => api.post(`/api/m365/users/${id}/sign-out`), 'Signed out of Microsoft 365') },
      ]} />
      {u.synced && <Info title="Synced from AD">Entra Connect copies this account from AD, so change its details and password there. Licences are set here.</Info>}
      <KeyValues items={[['Sign-in name', u.userPrincipalName], ['Email', u.mail || 'No mailbox yet'], ['Status', <StatusBadge key="s" ok={u.enabled} okText="Can sign in" badText="Blocked" />], ['Created', fmtDate(u.createdDateTime)]]} />
      <Card>
        <CardHeader header={<Text weight="semibold">Details</Text>} />
        <div style={grid}>
          {EDIT.map(([k, label]) => <TextField key={k} label={label} value={form[k] ?? String(u[k] || '')} disabled={u.synced && k !== 'usageLocation'} maxLength={k === 'usageLocation' ? 2 : undefined} onChange={(x) => setForm({ ...form, [k]: x })} />)}
        </div>
        <div><Button disabled={!dirty || busy} onClick={() => act(() => api.patch(`/api/m365/users/${id}`, form), 'Saved')}>Save</Button></div>
      </Card>
      <Card>
        <CardHeader header={<Text weight="semibold">Licences</Text>} />
        <ErrorBar error={opts.error} />
        {opts.data && <LicencePicker o={opts.data} value={lic} onChange={setLic} owned={had} />}
        <div><Button disabled={busy || (!add.length && !remove.length)} onClick={saveLic}>Save licences</Button></div>
      </Card>
      {reset && <MsPasswordDialog u={u} onClose={() => setReset(false)} />}
    </div>
  );
}

/** The Microsoft 365 tab of an AD user: the account with the same address, or a way to make one. */
export function MsForAdUser({ obj, onChanged }: { obj: DirEntry; onChanged?: () => void }) {
  const match = [...new Set([first(obj, 'mail'), first(obj, 'userPrincipalName')].map((x) => String(x || '').toLowerCase()).filter(Boolean))].join(',');
  const q = useAsync(() => api.get<{ users: MsUser[] }>('/api/m365/users', { match: match || '@' }), [match]);
  const [create, setCreate] = useState(false);
  if (q.error) return <ErrorBar error={q.error} />;
  if (!q.data) return <Loading />;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {q.data.users.map((u) => <MsAccountView key={u.id} id={u.id} onChanged={onChanged} />)}
      {!q.data.users.length && (
        <>
          <Info title="No Microsoft 365 account found">Looked for {match.split(',').filter(Boolean).join(' and ') || 'an email address, but this user has none'}. If they have one under another address, put that address in the user's Email field.</Info>
          <div><Button appearance="primary" icon={<PersonAddRegular />} onClick={() => setCreate(true)}>Create one</Button></div>
        </>
      )}
      {create && <NewMsUserDialog forUser={obj} onClose={() => { setCreate(false); q.reload(); }} onDone={() => onChanged?.()} />}
    </div>
  );
}

export const MsStateBadge = ({ u }: { u: MsUser }) => <Badge appearance="tint" color={u.enabled ? 'success' : 'danger'}>{u.enabled ? 'Can sign in' : 'Blocked'}</Badge>;
