import React, { useEffect, useState } from 'react';
import { Badge, Button, Card, CardHeader, Checkbox, Radio, RadioGroup, Text, tokens } from '@fluentui/react-components';
import { CheckmarkRegular, KeyRegular, PersonAddRegular, ProhibitedRegular } from '@fluentui/react-icons';
import { useAuth } from '../App.tsx';
import { api } from '../api.ts';
import { CommandBar, ErrorBar, Info, KeyValues, Loading, SelectField, SimpleDialog, StatusBadge, TextField, useAsync, useUi } from './common.tsx';
import { PasswordReveal } from './dialogs.tsx';
import { suggestAddress } from './M365.tsx';
import { first, fmtDate } from '../util.ts';
import type { DirEntry } from '../types.ts';

// ------------------------------------------------------------------ Google and the mail server work alike here
export type Provider = 'google' | 'stalwart';
export const PROVIDERS: Provider[] = ['google', 'stalwart'];
export const MAIL_LABEL: Record<Provider, string> = { google: 'Google', stalwart: 'Mail server' };

/** /api/<provider>/options */
export interface MailOptions {
  name: string;
  domains: { name: string; default: boolean }[];
  org_units: string[];
  /** Accounts can be created on their own (not when the mail server takes them from AD). */
  create: boolean;
  must_change: boolean;
  /** The mail server checks people against AD. */
  linked: boolean;
}

export interface MailUser {
  id: string;
  address: string;
  displayName: string;
  givenName: string;
  surname: string;
  jobTitle: string;
  department: string;
  org_unit: string;
  enabled: boolean;
  admin: boolean;
  created: string;
  mailbox: boolean;
  used?: number;
  /** true, or why its password isn't set here. */
  password: true | string;
}

export interface MailCreated { ok: boolean; address: string; error?: string; password?: string | null; warnings: string[]; linked?: boolean }

/** What the form edits. An empty `local` follows the suggestion. */
export interface MailDraft { on: boolean; local: string; domain: string; org_unit: string }
export const MAIL_EMPTY: MailDraft = { on: false, local: '', domain: '', org_unit: '' };

const grid: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12, alignItems: 'start' };
const muted: React.CSSProperties = { color: tokens.colorNeutralForeground3 };

export const useLinked = (p: Provider) => { const { me } = useAuth(); return (me.linked || []).includes(p); };
export const useMailOptions = (p: Provider, on = true) => useAsync<MailOptions | null>(() => (on ? api.get<MailOptions>(`/api/${p}/options`) : null), [p, on]);
const domainOf = (o: MailOptions, d: { domain: string }) => (o.domains.some((x) => x.name === d.domain) ? d.domain : (o.domains.find((x) => x.default) || o.domains[0])?.name || '');
export const mailBody = (o: MailOptions, d: MailDraft, suggested: string) => ({ address: `${d.local.trim() || suggested}@${domainOf(o, d)}`, org_unit: d.org_unit });

export function MailFields({ p, o, v, onChange, suggested }: { p: Provider; o: MailOptions; v: MailDraft; onChange: (v: MailDraft) => void; suggested: string }) {
  return (
    <div style={grid}>
      <TextField label="Email address" value={v.local} onChange={(x) => onChange({ ...v, local: x.replace(/@.*$/, '') })} placeholder={suggested || 'first.last'} hint={`Also the sign-in name ${p === 'google' ? 'at Google' : 'for email'}`} />
      <SelectField label="Domain" value={domainOf(o, v)} onChange={(x) => onChange({ ...v, domain: x })} options={o.domains.map((d) => ({ value: d.name, label: `@${d.name}` }))} />
      {o.org_units.length > 1 && <SelectField label="Organizational unit at Google" value={v.org_unit || '/'} onChange={(x) => onChange({ ...v, org_unit: x })} options={o.org_units.map((u) => ({ value: u, label: u === '/' ? 'Top level' : u }))} />}
    </div>
  );
}

/** What happened with one account, after creating a user. */
export function MailOutcome({ p, r, onRetry, busy }: { p: Provider; r: MailCreated; onRetry?: () => void; busy?: boolean }) {
  if (!r.ok) {
    return (
      <Info intent="error" title={p === 'google' ? 'The Google account wasn\'t created' : 'The mail account wasn\'t created'}>
        {r.error} The AD user exists and can be used. {onRetry && <Button size="small" disabled={busy} onClick={onRetry}>{busy ? 'Trying…' : 'Try again'}</Button>}
      </Info>
    );
  }
  return (
    <>
      <Info intent="success" title={r.linked ? 'Email is ready' : p === 'google' ? 'Google account created' : 'Mail account created'}>
        {r.address}{r.linked ? '. They use their AD password. The mailbox appears at their first sign-in or email.' : p === 'google' ? '. Gmail can take a few minutes to appear.' : ''}
      </Info>
      <PasswordReveal password={r.password} label={`Temporary ${p === 'google' ? 'Google' : 'email'} password`} />
      {r.warnings.length > 0 && <Info intent="warning" title={MAIL_LABEL[p]}>{r.warnings.join('. ')}</Info>}
    </>
  );
}

/** The part of "Add a user" for one provider. */
export function MailSection({ p, o, error, v, onChange, suggested }: { p: Provider; o: MailOptions | null | undefined; error: unknown; v: MailDraft; onChange: (v: MailDraft) => void; suggested: string }) {
  return (
    <>
      <Text weight="semibold">{MAIL_LABEL[p]}</Text>
      <ErrorBar error={error} />
      <Checkbox label={p === 'google' ? 'Also create a Google account with Gmail' : o?.linked ? 'Also give them a mailbox' : 'Also create a mail account'} checked={v.on} disabled={!o} onChange={(_, d) => onChange({ ...v, on: !!d.checked })} />
      {v.on && o && <MailFields p={p} o={o} v={v} onChange={onChange} suggested={suggested} />}
      {v.on && o?.linked && <Text size={200} style={muted}>The mail server checks people against AD, so there is one password.</Text>}
    </>
  );
}

// ------------------------------------------------------------------ create one on its own
export function NewMailUserDialog({ p, onClose, onDone, forUser }: { p: Provider; onClose: () => void; onDone: () => void; forUser?: DirEntry }) {
  const opts = useMailOptions(p);
  const of = (a: string) => (forUser ? String(first(forUser, a) || '') : '');
  const [u, setU] = useState({ givenName: of('givenName'), surname: of('sn'), displayName: of('displayName'), jobTitle: of('title'), department: of('department') });
  const [mailLocal, mailDomain] = of('mail').toLowerCase().split('@');
  const [v, setV] = useState<MailDraft>({ ...MAIL_EMPTY, on: true, domain: mailDomain || '' });
  const [must, setMust] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<MailCreated | null>(null);
  const o = opts.data;
  const suggested = o?.domains.some((d) => d.name === mailDomain) ? mailLocal : suggestAddress(u.givenName, u.surname, of('sAMAccountName'));
  const set = (k: keyof typeof u) => (x: string) => setU((s) => ({ ...s, [k]: x }));
  const run = async () => {
    if (!o) return;
    setBusy(true); setError(null);
    try {
      setDone(await api.post<MailCreated>(`/api/${p}/users`, { ...u, displayName: u.displayName || `${u.givenName} ${u.surname}`.trim(), ...mailBody(o, v, suggested), must_change: must && o.must_change, dn: forUser?.dn || '' }));
      onDone();
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open wide title={`${p === 'google' ? 'Google account' : 'Mail account'}${forUser ? ` for ${u.displayName || of('name')}` : ''}`} onClose={onClose}
      actions={done ? <Button appearance="primary" onClick={onClose}>Done</Button>
        : <><Button appearance="primary" disabled={busy || !o || !(v.local || suggested)} onClick={run}>{busy ? 'Creating…' : 'Create account'}</Button><Button onClick={onClose}>Cancel</Button></>}>
      <ErrorBar error={opts.error} />
      {opts.loading && !o && <Loading />}
      {done ? <MailOutcome p={p} r={done} /> : o && (
        <>
          <div style={grid}>
            <TextField label="First name" required={p === 'google'} value={u.givenName} onChange={set('givenName')} />
            <TextField label="Last name" required={p === 'google'} value={u.surname} onChange={set('surname')} />
            <TextField label="Display name" value={u.displayName} onChange={set('displayName')} placeholder={`${u.givenName} ${u.surname}`.trim()} />
            {p === 'google' && <TextField label="Job title" value={u.jobTitle} onChange={set('jobTitle')} />}
            {p === 'google' && <TextField label="Department" value={u.department} onChange={set('department')} />}
          </div>
          <MailFields p={p} o={o} v={v} onChange={setV} suggested={suggested} />
          {o.linked ? <Text>They sign in to their email with their AD password.</Text> : (
            <>
              {o.must_change && <Checkbox label="Require password change at first sign-in" checked={must} onChange={(_, d) => setMust(!!d.checked)} />}
              <Text size={200} style={muted}>A temporary password is made up and shown once.</Text>
            </>
          )}
          <ErrorBar error={error} />
        </>
      )}
    </SimpleDialog>
  );
}

// ------------------------------------------------------------------ one account
function MailPasswordDialog({ p, u, must_change, onClose }: { p: Provider; u: MailUser; must_change: boolean; onClose: () => void }) {
  const [gen, setGen] = useState(true);
  const [pw, setPw] = useState('');
  const [must, setMust] = useState(must_change);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<{ password: string | null } | null>(null);
  const run = async () => {
    setBusy(true); setError(null);
    try { setDone(await api.post(`/api/${p}/users/${u.id}/password`, { password: gen ? '' : pw, must_change: must })); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open title={`Reset the ${p === 'google' ? 'Google' : 'email'} password of ${u.displayName}`} onClose={onClose}
      actions={done ? <Button appearance="primary" onClick={onClose}>Done</Button> : <><Button appearance="primary" disabled={busy || (!gen && pw.length < 8)} onClick={run}>Reset</Button><Button onClick={onClose}>Cancel</Button></>}>
      {done ? (done.password ? <PasswordReveal password={done.password} /> : <Info intent="success">Password changed.</Info>) : (
        <>
          <Text>This changes only this account. To change it together with the AD password, use Reset password on the AD user.</Text>
          <RadioGroup value={gen ? 'g' : 'm'} onChange={(_, d) => setGen(d.value === 'g')}><Radio value="g" label="Make up a password" /><Radio value="m" label="Let me choose" /></RadioGroup>
          {!gen && <TextField label="Password" type="password" value={pw} onChange={setPw} autoComplete="new-password" hint="At least 8 characters" />}
          {must_change && <Checkbox label="Require password change at next sign-in" checked={must} onChange={(_, d) => setMust(!!d.checked)} />}
          <ErrorBar error={error} />
        </>
      )}
    </SimpleDialog>
  );
}

export function MailAccountView({ p, id, onChanged }: { p: Provider; id: string; onChanged?: () => void }) {
  const q = useAsync(() => api.get<MailUser>(`/api/${p}/users/${id}`), [p, id]);
  const opts = useMailOptions(p);
  const [form, setForm] = useState<Partial<Record<keyof MailUser, string>>>({});
  const [reset, setReset] = useState(false);
  const [busy, setBusy] = useState(false);
  const { notify, confirm } = useUi();
  const u = q.data;
  const o = opts.data;
  useEffect(() => { setForm({}); }, [u]);
  if (q.error) return <ErrorBar error={q.error} />;
  if (!u) return <Loading />;
  const act = async (fn: () => Promise<unknown>, ok: string) => { setBusy(true); try { await fn(); notify.success(ok); q.reload(); onChanged?.(); } catch (e) { notify.error(e); } finally { setBusy(false); } };
  const block = async () => {
    if (u.enabled && !(await confirm({ title: `Block ${u.displayName}`, danger: true, confirmLabel: 'Block sign-in',
      message: `They can't sign in ${p === 'google' ? 'to Google' : 'to their email or send any'} until you allow it again. ${p === 'google' ? '' : 'Mail keeps arriving. '}Their AD account isn't changed.` }))) return;
    act(() => api.post(`/api/${p}/users/${id}/block`, { blocked: u.enabled }), u.enabled ? 'Sign-in blocked' : 'Sign-in allowed');
  };
  const fields: [keyof MailUser, string][] = p === 'google' ? [['displayName', 'Display name'], ['givenName', 'First name'], ['surname', 'Last name'], ['jobTitle', 'Job title'], ['department', 'Department']] : [['displayName', 'Display name']];
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <CommandBar items={[
        u.password === true && { label: 'Reset password', icon: <KeyRegular />, onClick: () => setReset(true) },
        { label: u.enabled ? 'Block sign-in' : 'Allow sign-in', icon: u.enabled ? <ProhibitedRegular /> : <CheckmarkRegular />, onClick: block },
      ]} />
      {u.password !== true && <Info>{u.password}.</Info>}
      <KeyValues items={[['Address', u.address], ['Status', <span key="s"><StatusBadge ok={u.enabled} okText="Can sign in" badText="Blocked" /> {u.admin && <Badge appearance="outline">Administrator</Badge>}</span>], ['Created', fmtDate(u.created)],
        p === 'google' && ['Gmail', u.mailbox ? 'Yes' : 'No mailbox (yet)'], u.used !== undefined && ['Mail stored', `${(u.used / 1e6).toFixed(1)} MB`]]} />
      {!(o?.linked) && (
        <Card>
          <CardHeader header={<Text weight="semibold">Details</Text>} />
          <div style={grid}>
            {fields.map(([k, label]) => <TextField key={k} label={label} value={form[k] ?? String(u[k] || '')} onChange={(x) => setForm({ ...form, [k]: x })} />)}
            {(o?.org_units.length || 0) > 1 && <SelectField label="Organizational unit at Google" value={form.org_unit ?? u.org_unit} onChange={(x) => setForm({ ...form, org_unit: x })} options={o!.org_units.map((x) => ({ value: x, label: x === '/' ? 'Top level' : x }))} />}
          </div>
          <div><Button disabled={busy || !Object.keys(form).length} onClick={() => act(() => api.patch(`/api/${p}/users/${id}`, form), 'Saved')}>Save</Button></div>
        </Card>
      )}
      {reset && <MailPasswordDialog p={p} u={u} must_change={!!o?.must_change} onClose={() => setReset(false)} />}
    </div>
  );
}

// ------------------------------------------------------------------ the accounts of an AD user
export interface LinkedAccount { provider: 'google' | 'microsoft' | 'stalwart'; label: string; id: string; address: string; enabled: boolean; password: true | string; error?: string }

export const useLinkedAccounts = (dn: string | null | undefined, on = true) => {
  const { me } = useAuth();
  const any = on && !!dn && (me.linked || []).length > 0;
  return useAsync<LinkedAccount[]>(() => (any ? api.get<{ accounts: LinkedAccount[] }>('/api/linked/accounts', { dn: dn! }).then((r) => r.accounts) : []), [dn, any]);
};

/** The tab of an AD user for one provider: the account with the same address, or a way to make one. */
export function MailForAdUser({ p, obj, onChanged }: { p: Provider; obj: DirEntry; onChanged?: () => void }) {
  const q = useLinkedAccounts(obj.dn);
  const opts = useMailOptions(p);
  const [create, setCreate] = useState(false);
  if (q.error) return <ErrorBar error={q.error} />;
  if (!q.data) return <Loading />;
  const mine = q.data.filter((a) => a.provider === p);
  const linked = opts.data?.linked;
  const mail = String(first(obj, 'mail') || '');
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {mine.map((a) => (a.error ? <ErrorBar key={a.provider} error={new Error(a.error)} /> : <MailAccountView key={a.id} p={p} id={a.id} onChanged={onChanged} />))}
      {!mine.length && linked && (mail
        ? <Info title="No mailbox yet">It appears when {mail} signs in to email or gets a message for the first time.</Info>
        : <Info title="No email address">The mail server finds people by the Email field in AD. Fill it in on the General tab, or give them one here.</Info>)}
      {!mine.length && !linked && <Info title="No account found">Looked for {mail || 'an email address, but this user has none'}. If they have one under another address, put that address in the user's Email field.</Info>}
      {!mine.length && !(linked && mail) && <div><Button appearance="primary" icon={<PersonAddRegular />} onClick={() => setCreate(true)}>{linked ? 'Give them an address' : 'Create one'}</Button></div>}
      {create && <NewMailUserDialog p={p} forUser={obj} onClose={() => { setCreate(false); q.reload(); }} onDone={() => onChanged?.()} />}
    </div>
  );
}

// ------------------------------------------------------------------ onboarding macro
export interface MacroMail { enabled: boolean; address: string; domain: string; org_unit: string }

export function MacroMailSection({ p, value, onChange }: { p: Provider; value?: MacroMail; onChange: (v: MacroMail) => void }) {
  const on = useLinked(p);
  const opts = useMailOptions(p, on);
  const o = opts.data;
  const v = value || { enabled: false, address: '{givenName|lower|ascii}.{sn|lower|ascii}', domain: '', org_unit: '' };
  const set = (patch: Partial<MacroMail>) => onChange({ ...v, domain: v.domain || (o ? domainOf(o, v) : ''), ...patch });
  if (!on && !v.enabled) return null;
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">{MAIL_LABEL[p]}</Text>} />
      <ErrorBar error={opts.error} />
      <Checkbox label={p === 'google' ? 'Also create a Google account with Gmail' : 'Also give them a mailbox on the mail server'} checked={v.enabled} onChange={(_, d) => set({ enabled: !!d.checked })} />
      {v.enabled && (
        <div style={grid}>
          <TextField label="Email address template (before the @)" value={v.address} onChange={(x) => set({ address: x })} />
          {o && <SelectField label="Domain" value={domainOf(o, v)} onChange={(x) => set({ domain: x })} options={o.domains.map((d) => ({ value: d.name, label: `@${d.name}` }))} />}
          {(o?.org_units.length || 0) > 1 && <SelectField label="Organizational unit at Google" value={v.org_unit || '/'} onChange={(x) => set({ org_unit: x })} options={o!.org_units.map((x) => ({ value: x, label: x === '/' ? 'Top level' : x }))} />}
        </div>
      )}
      {v.enabled && !o?.linked && <Text size={200} style={muted}>It gets the same temporary password as the AD account.</Text>}
    </Card>
  );
}
