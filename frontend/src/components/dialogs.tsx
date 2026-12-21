import React, { useState } from 'react';
import { Button, Checkbox, Field, Radio, RadioGroup, Text, tokens } from '@fluentui/react-components';
import { CopyRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { ErrorBar, Info, ObjectPicker, OuPicker, SelectField, SimpleDialog, TextField, invalidateOuCache, useUi, useUpnSuffixes } from './common.tsx';
import { useAuth } from '../App.tsx';
import { MS_EMPTY, MsFields, MsOutcome, msBody, suggestAddress, useMsOptions } from './M365.tsx';
import type { MsCreated, MsDraft } from './M365.tsx';
import { MAIL_EMPTY, MailOutcome, MailSection, PROVIDERS, mailBody, useLinked, useLinkedAccounts, useMailOptions } from './MailAccounts.tsx';
import type { LinkedAccount, MailCreated, MailDraft, Provider } from './MailAccounts.tsx';
import { copyText, dnName } from '../util.ts';

/** Props shared by the create/reset dialogs. onDone gets the server's reply. */
export interface DialogProps {
  open?: boolean;
  onClose: () => void;
  onDone?: (result?: any) => void;
  defaultParent?: string;
}

interface Outcome {
  dn: string;
  ok: boolean;
  error?: string;
}

export function PasswordReveal({ password, label = 'Temporary password' }: { password?: string | null; label?: string }) {
  const { notify } = useUi();
  if (!password) return null;
  return (
    <Info intent="success" title={label}>
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
        <code style={{ fontSize: 16, userSelect: 'all' }}>{password}</code>
        <Button size="small" icon={<CopyRegular />} onClick={async () => { if (await copyText(password)) notify.success('Copied'); }}>Copy</Button>
      </span>
      <div style={{ fontSize: 12 }}>This is the only time the password is shown.</div>
    </Info>
  );
}

export function ResetPasswordDialog({ dn, open, onClose, onDone }: DialogProps & { dn: string | null | undefined }) {
  const [name] = useState(dnName(dn || '')); // the list forgets its selection when it reloads after the change
  const [mode, setMode] = useState<'generate' | 'manual'>('generate');
  const [pw, setPw] = useState('');
  const [mustChange, setMustChange] = useState(true);
  const [unlock, setUnlock] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<{ password?: string; accounts?: { provider: string; label: string; address: string; ok: boolean; error?: string }[] } | null>(null);
  // the same person's Google, Microsoft 365 and mail server accounts
  const others = useLinkedAccounts(dn, !!open);
  const [ad, setAd] = useState(true);
  const [also, setAlso] = useState<string[]>([]);
  const keyOf = (a: LinkedAccount) => `${a.provider} ${a.id}`;
  const picked = (others.data || []).filter((a) => !a.error && also.includes(keyOf(a)));
  const submit = async () => {
    setBusy(true); setError(null);
    try {
      const r = await api.post('/api/users/reset-password', { dn, password: mode === 'manual' ? pw : '', generate: mode === 'generate', must_change: mustChange, unlock, ad, also: picked.map((a) => ({ provider: a.provider, id: a.id })) });
      setResult(r); onDone?.();
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  const close = () => { setResult(null); setPw(''); setError(null); setAlso([]); setAd(true); onClose(); };
  return (
    <SimpleDialog open={open} onClose={close} title={`Reset password — ${name}`}
      actions={result ? <Button appearance="primary" onClick={close}>Done</Button> : <><Button appearance="primary" disabled={busy || (mode === 'manual' && !pw) || (!ad && !picked.length)} onClick={submit}>{busy ? 'Changing…' : 'Reset password'}</Button><Button onClick={close}>Cancel</Button></>}>
      {result ? (
        <>
          {result.password ? <PasswordReveal password={result.password} /> : <Info intent="success">Password updated.</Info>}
          {!!result.accounts?.length && ad && <Info intent="success" title="Active Directory">Changed</Info>}
          {result.accounts?.map((a) => <Info key={a.provider + a.address} intent={a.ok ? 'success' : 'error'} title={`${a.label} ${a.address}`}>{a.ok ? 'Changed' : `Not changed: ${a.error}`}</Info>)}
        </>
      ) : (
        <>
          {!!others.data?.length && (
            <Field label="Change the password of">
              <div>
                <div><Checkbox label="Active Directory" checked={ad} onChange={(_, d) => setAd(!!d.checked)} /></div>
                {others.data.map((a) => (
                  <div key={keyOf(a)}><Checkbox disabled={!!a.error || a.password !== true} checked={also.includes(keyOf(a))} onChange={(_, d) => setAlso(d.checked ? [...also, keyOf(a)] : also.filter((x) => x !== keyOf(a)))}
                    label={<span>{a.label}{a.address ? ` · ${a.address}` : ''}{(a.error || a.password !== true) && <Text size={200} block style={{ color: tokens.colorNeutralForeground3 }}>{a.error || a.password}</Text>}</span>} /></div>
                ))}
              </div>
            </Field>
          )}
          <RadioGroup value={mode} onChange={(_, d) => setMode(d.value as 'generate' | 'manual')}>
            <Radio value="generate" label="Automatically create a password" />
            <Radio value="manual" label="Let me create the password" />
          </RadioGroup>
          {mode === 'manual' && <TextField label="Password" type="password" value={pw} onChange={setPw} />}
          <Checkbox label="Require this user to change their password when they first sign in" checked={mustChange} onChange={(_, d) => setMustChange(!!d.checked)} />
          <Checkbox label="Unlock the account" checked={unlock} disabled={!ad} onChange={(_, d) => setUnlock(!!d.checked)} />
          <ErrorBar error={error} />
        </>
      )}
    </SimpleDialog>
  );
}

export function MoveDialog({ dns, open, onClose, onDone }: DialogProps & { dns: string[] }) {
  const [target, setTarget] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { notify } = useUi();
  const submit = async () => {
    setBusy(true); setError(null);
    try {
      const r = await api.post<{ results: Outcome[] }>('/api/dir/move', { dns, target });
      const failed = r.results.filter((x) => !x.ok);
      if (failed.length) setError(new Error(failed.map((f) => `${dnName(f.dn)}: ${f.error}`).join('\n')));
      else { notify.success(`Moved ${dns.length} object(s)`); onDone?.(r.results); onClose(); }
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open={open} onClose={onClose} title={`Move ${dns.length} object(s)`}
      actions={<><Button appearance="primary" disabled={!target || busy} onClick={submit}>Move</Button><Button onClick={onClose}>Cancel</Button></>}>
      <OuPicker label="Destination" value={target} onChange={setTarget} required />
      <ErrorBar error={error} />
    </SimpleDialog>
  );
}

// ------------------------------------------------------------------ create dialogs
interface NewUser {
  parent: string; givenName: string; initials: string; sn: string; displayName: string; sAMAccountName: string;
  userPrincipalName: string; password: string; generate_password: boolean; must_change: boolean; enabled: boolean;
  password_never_expires: boolean; groups: string[]; attributes: { mail: string; title: string; department: string };
}

export function NewUserDialog({ open, onClose, onDone, defaultParent }: DialogProps) {
  const empty: NewUser = { parent: defaultParent || '', givenName: '', initials: '', sn: '', displayName: '', sAMAccountName: '', userPrincipalName: '', password: '', generate_password: true, must_change: true, enabled: true, password_never_expires: false, groups: [], attributes: { mail: '', title: '', department: '' } };
  const [u, setU] = useState(empty);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<{ dn: string; password?: string; warnings?: string[]; microsoft?: MsCreated; accounts?: Partial<Record<Provider, MailCreated>> } | null>(null);
  // A Microsoft 365 account next to the AD one, when a tenant is connected
  const { me } = useAuth();
  const [ms, setMs] = useState(false);
  const [msDraft, setMsDraft] = useState<MsDraft>(MS_EMPTY);
  const [samePw, setSamePw] = useState(true);
  const msOpts = useMsOptions(!!me.m365 && !!open);
  const mo = msOpts.data;
  const [mailLocal, mailDomain] = u.attributes.mail.toLowerCase().split('@');
  const msV = { ...msDraft, domain: msDraft.domain || (mo?.domains.some((d) => d.name === mailDomain && !d.federated) ? mailDomain : '') };
  const msSuggested = mailLocal || suggestAddress(u.givenName, u.sn, u.sAMAccountName);
  // and/or one at Google or on the mail server
  const has = { google: useLinked('google'), stalwart: useLinked('stalwart') };
  const mOpts = { google: useMailOptions('google', has.google && !!open), stalwart: useMailOptions('stalwart', has.stalwart && !!open) };
  const [mails, setMails] = useState<Record<Provider, MailDraft>>({ google: MAIL_EMPTY, stalwart: MAIL_EMPTY });
  const mailV = (p: Provider): MailDraft => ({ ...mails[p], domain: mails[p].domain || mailDomain || '' });
  const wanted = PROVIDERS.filter((p) => mails[p].on && mOpts[p].data);
  // With extra sign-in suffixes, the UPN is picked as name + suffix; otherwise it's one free-text field as before.
  const suffixes = useUpnSuffixes();
  const pickSuffix = !!suffixes?.suffixes.length;
  const [upnName, setUpnName] = useState('');
  const [upnSuffix, setUpnSuffix] = useState('');
  const set = <K extends keyof NewUser>(k: K, v: NewUser[K]) => setU((p) => {
    const n = { ...p, [k]: v };
    if (k === 'givenName' || k === 'sn') {
      const auto = `${n.givenName} ${n.sn}`.trim();
      if (!p.displayName || p.displayName === `${p.givenName} ${p.sn}`.trim()) n.displayName = auto;
    }
    return n;
  });
  const close = () => { setU(empty); setUpnName(''); setUpnSuffix(''); setMs(false); setMsDraft(MS_EMPTY); setMails({ google: MAIL_EMPTY, stalwart: MAIL_EMPTY }); setResult(null); setError(null); onClose(); };
  const submit = async () => {
    setBusy(true); setError(null);
    try {
      const name = upnName.trim() || u.sAMAccountName;
      const upn = pickSuffix ? (name ? `${name}@${upnSuffix || suffixes?.domain}` : '') : u.userPrincipalName;
      const body = { ...u, userPrincipalName: upn, attributes: Object.fromEntries(Object.entries(u.attributes).filter(([, v]) => v)) };
      const r = await api.post('/api/users', { ...body, ...(ms && mo ? { microsoft: msBody(mo, msV, msSuggested), same_password: samePw } : {}),
        accounts: Object.fromEntries(wanted.map((p) => [p, mailBody(mOpts[p].data!, mailV(p), msSuggested)])), same_password: samePw });
      setResult(r); onDone?.(r);
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  const retryMail = async (p: Provider) => {
    const o = mOpts[p].data;
    if (!o || !result) return;
    setBusy(true);
    const refused = /password|weak/i.test(result.accounts?.[p]?.error || '');
    let r: MailCreated;
    try {
      r = await api.post<MailCreated>(`/api/${p}/users`, { ...mailBody(o, mailV(p), msSuggested), displayName: u.displayName, givenName: u.givenName, surname: u.sn, jobTitle: u.attributes.title, department: u.attributes.department,
        password: samePw && !refused ? result.password || u.password : '', must_change: u.must_change, enabled: u.enabled, dn: result.dn });
    } catch (e) { r = { ok: false, address: '', error: (e as Error).message, warnings: [] }; } finally { setBusy(false); }
    setResult({ ...result, accounts: { ...result.accounts, [p]: r } });
  };
  // whose first password is the one shown at the top
  const shared = result ? [result.microsoft?.ok && !result.microsoft.password && 'Microsoft 365', ...PROVIDERS.map((p) => { const r = result.accounts?.[p]; return r?.ok && !r.password && (p === 'google' ? 'Google' : 'email'); })].filter(Boolean) : [];
  const retryMs = async () => {
    if (!mo || !result) return;
    setBusy(true);
    const refused = /password/i.test(result.microsoft?.error || ''); // Microsoft didn't accept the shared one: make up another
    try {
      const r = await api.post<MsCreated>('/api/m365/users', { ...msBody(mo, msV, msSuggested), displayName: u.displayName, givenName: u.givenName, surname: u.sn, jobTitle: u.attributes.title, department: u.attributes.department,
        password: samePw && !refused ? result.password || u.password : '', must_change: u.must_change, enabled: u.enabled, dn: result.dn });
      setResult({ ...result, microsoft: r });
    } catch (e) { setResult({ ...result, microsoft: { ok: false, address: '', error: (e as Error).message, licences: [], warnings: [] } }); } finally { setBusy(false); }
  };
  const grid = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 };
  return (
    <SimpleDialog open={open} onClose={close} title="Add a user" wide
      actions={result ? <Button appearance="primary" onClick={close}>Done</Button> : <><Button appearance="primary" disabled={busy || !u.sAMAccountName || !u.parent} onClick={submit}>{busy ? 'Creating…' : 'Create user'}</Button><Button onClick={close}>Cancel</Button></>}>
      {result ? (
        <>
          <Info intent="success" title="User created">{result.dn}</Info>
          <PasswordReveal password={result.password} label={shared.length ? `Temporary password, for AD and ${shared.join(' and ')}` : undefined} />
          {!!result.warnings?.length && <Info intent="warning" title="Some group memberships failed">{result.warnings.join('; ')}</Info>}
          {result.microsoft && <MsOutcome r={result.microsoft} onRetry={retryMs} busy={busy} />}
          {PROVIDERS.map((p) => result.accounts?.[p] && <MailOutcome key={p} p={p} r={result.accounts[p]!} onRetry={() => retryMail(p)} busy={busy} />)}
        </>
      ) : (
        <>
          <Text weight="semibold">Basics</Text>
          <div style={grid}>
            <TextField label="First name" value={u.givenName} onChange={(v) => set('givenName', v)} />
            <TextField label="Last name" value={u.sn} onChange={(v) => set('sn', v)} />
            <TextField label="Display name" value={u.displayName} onChange={(v) => set('displayName', v)} />
            <TextField label="Initials" value={u.initials} onChange={(v) => set('initials', v)} />
            <TextField label="Username (sAMAccountName)" required value={u.sAMAccountName} onChange={(v) => set('sAMAccountName', v)} hint="Max 20 characters" />
            {pickSuffix && suffixes ? (
              <>
                <TextField label="Sign-in name" value={upnName} onChange={setUpnName} placeholder={u.sAMAccountName || 'Same as the username'} />
                <SelectField label="Sign-in suffix" value={upnSuffix || suffixes.domain} onChange={setUpnSuffix} options={suffixes.all.map((s) => ({ value: s, label: `@${s}` }))} />
              </>
            ) : (
              <TextField label="User principal name" value={u.userPrincipalName} onChange={(v) => set('userPrincipalName', v)} placeholder={u.sAMAccountName ? `${u.sAMAccountName}@<domain>` : ''} />
            )}
            <TextField label="Email" value={u.attributes.mail} onChange={(v) => setU({ ...u, attributes: { ...u.attributes, mail: v } })} />
            <TextField label="Job title" value={u.attributes.title} onChange={(v) => setU({ ...u, attributes: { ...u.attributes, title: v } })} />
            <TextField label="Department" value={u.attributes.department} onChange={(v) => setU({ ...u, attributes: { ...u.attributes, department: v } })} />
          </div>
          <OuPicker value={u.parent} onChange={(v) => set('parent', v)} required />
          <Text weight="semibold">Password</Text>
          <RadioGroup value={u.generate_password ? 'g' : 'm'} onChange={(_, d) => set('generate_password', d.value === 'g')}>
            <Radio value="g" label="Automatically create a password" />
            <Radio value="m" label="Let me create the password" />
          </RadioGroup>
          {!u.generate_password && <TextField label="Password" type="password" value={u.password} onChange={(v) => set('password', v)} />}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16 }}>
            <Checkbox label="Require password change at first sign-in" checked={u.must_change} onChange={(_, d) => set('must_change', !!d.checked)} />
            <Checkbox label="Account enabled" checked={u.enabled} onChange={(_, d) => set('enabled', !!d.checked)} />
            <Checkbox label="Password never expires" checked={u.password_never_expires} onChange={(_, d) => set('password_never_expires', !!d.checked)} />
          </div>
          <ObjectPicker label="Groups" types="group" multiple value={u.groups} onChange={(v) => set('groups', v)} />
          {!!me.m365 && (
            <>
              <Text weight="semibold">Microsoft 365</Text>
              <ErrorBar error={msOpts.error} />
              {mo?.synced ? <Info>This Microsoft tenant is synced from AD, so the Microsoft account appears by itself after the next sync. Then assign its licence under Microsoft 365.</Info> : (
                <Checkbox label="Also create a Microsoft 365 account with email" checked={ms} disabled={!mo} onChange={(_, d) => setMs(!!d.checked)} />
              )}
              {ms && mo && (
                <>
                  <MsFields o={mo} v={msV} onChange={setMsDraft} suggested={msSuggested} />
                </>
              )}
            </>
          )}
          {PROVIDERS.map((p) => has[p] && <MailSection key={p} p={p} o={mOpts[p].data} error={mOpts[p].error} v={mailV(p)} onChange={(v) => setMails((m) => ({ ...m, [p]: v }))} suggested={msSuggested} />)}
          {((ms && mo) || wanted.some((p) => !mOpts[p].data!.linked)) && (
            <>
              <Checkbox label="Same temporary password as in AD" checked={samePw} onChange={(_, d) => setSamePw(!!d.checked)} />
              <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>The accounts aren't linked: if someone changes one password later, the others stay. Reset password on the AD user can change them together. The address also goes into the AD user's Email field.</Text>
            </>
          )}
          <ErrorBar error={error} />
        </>
      )}
    </SimpleDialog>
  );
}

export function NewGroupDialog({ open, onClose, onDone, defaultParent }: DialogProps) {
  const empty = { parent: defaultParent || '', name: '', sAMAccountName: '', scope: 'global', security: true, description: '', mail: '', members: [] as string[] };
  const [g, setG] = useState(empty);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const close = () => { setG(empty); setError(null); onClose(); };
  const submit = async () => {
    setBusy(true); setError(null);
    try { const r = await api.post('/api/groups', g); onDone?.(r); close(); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open={open} onClose={close} title="Add a group"
      actions={<><Button appearance="primary" disabled={busy || !g.name || !g.parent} onClick={submit}>Create</Button><Button onClick={close}>Cancel</Button></>}>
      <TextField label="Group name" required value={g.name} onChange={(v) => setG({ ...g, name: v })} />
      <TextField label="Group name (pre-Windows 2000)" value={g.sAMAccountName} onChange={(v) => setG({ ...g, sAMAccountName: v })} placeholder={g.name} />
      <TextField label="Description" value={g.description} onChange={(v) => setG({ ...g, description: v })} />
      <TextField label="Email" value={g.mail} onChange={(v) => setG({ ...g, mail: v })} />
      <SelectField label="Group scope" value={g.scope} onChange={(v) => setG({ ...g, scope: v })}
        options={[{ value: 'global', label: 'Global' }, { value: 'domainlocal', label: 'Domain local' }, { value: 'universal', label: 'Universal' }]} />
      <SelectField label="Group type" value={g.security ? 's' : 'd'} onChange={(v) => setG({ ...g, security: v === 's' })}
        options={[{ value: 's', label: 'Security' }, { value: 'd', label: 'Distribution' }]} />
      <OuPicker value={g.parent} onChange={(v) => setG({ ...g, parent: v })} required />
      <ObjectPicker label="Members" types="user,group,computer,contact" multiple value={g.members} onChange={(v) => setG({ ...g, members: v })} />
      <ErrorBar error={error} />
    </SimpleDialog>
  );
}

export function NewComputerDialog({ open, onClose, onDone, defaultParent }: DialogProps) {
  const [c, setC] = useState({ parent: defaultParent || '', name: '', description: '', managedBy: '' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async () => {
    setBusy(true); setError(null);
    try { const r = await api.post('/api/computers', c); onDone?.(r); onClose(); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open={open} onClose={onClose} title="Pre-stage a computer account"
      actions={<><Button appearance="primary" disabled={busy || !c.name || !c.parent} onClick={submit}>Create</Button><Button onClick={onClose}>Cancel</Button></>}>
      <TextField label="Computer name" required value={c.name} onChange={(v) => setC({ ...c, name: v.toUpperCase().slice(0, 15) })} hint="NetBIOS name, max 15 characters" />
      <TextField label="Description" value={c.description} onChange={(v) => setC({ ...c, description: v })} />
      <OuPicker value={c.parent} onChange={(v) => setC({ ...c, parent: v })} required />
      <ObjectPicker label="Managed by" types="user,group" value={c.managedBy} onChange={(v) => setC({ ...c, managedBy: v })} />
      <ErrorBar error={error} />
    </SimpleDialog>
  );
}

export function NewContactDialog({ open, onClose, onDone, defaultParent }: DialogProps) {
  const [c, setC] = useState({ parent: defaultParent || '', givenName: '', sn: '', displayName: '', mail: '' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async () => {
    setBusy(true); setError(null);
    try { const r = await api.post('/api/contacts', c); onDone?.(r); onClose(); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open={open} onClose={onClose} title="Add a contact"
      actions={<><Button appearance="primary" disabled={busy || !c.parent || !(c.displayName || c.givenName || c.sn)} onClick={submit}>Create</Button><Button onClick={onClose}>Cancel</Button></>}>
      <TextField label="First name" value={c.givenName} onChange={(v) => setC({ ...c, givenName: v })} />
      <TextField label="Last name" value={c.sn} onChange={(v) => setC({ ...c, sn: v })} />
      <TextField label="Display name" value={c.displayName} onChange={(v) => setC({ ...c, displayName: v })} placeholder={`${c.givenName} ${c.sn}`.trim()} />
      <TextField label="Email" value={c.mail} onChange={(v) => setC({ ...c, mail: v })} />
      <OuPicker value={c.parent} onChange={(v) => setC({ ...c, parent: v })} required />
      <ErrorBar error={error} />
    </SimpleDialog>
  );
}

export function NewOuDialog({ open, onClose, onDone, defaultParent }: DialogProps) {
  const [o, setO] = useState({ parent: defaultParent || '', name: '', description: '', protect: true });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async () => {
    setBusy(true); setError(null);
    try { const r = await api.post('/api/ous', o); invalidateOuCache(); onDone?.(r); onClose(); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open={open} onClose={onClose} title="Add an organizational unit"
      actions={<><Button appearance="primary" disabled={busy || !o.name || !o.parent} onClick={submit}>Create</Button><Button onClick={onClose}>Cancel</Button></>}>
      <TextField label="Name" required value={o.name} onChange={(v) => setO({ ...o, name: v })} />
      <TextField label="Description" value={o.description} onChange={(v) => setO({ ...o, description: v })} />
      <OuPicker label="Parent" value={o.parent} onChange={(v) => setO({ ...o, parent: v })} required />
      <Checkbox label="Protect container from accidental deletion" checked={o.protect} onChange={(_, d) => setO({ ...o, protect: !!d.checked })} />
      <ErrorBar error={error} />
    </SimpleDialog>
  );
}

export function DeleteDialog({ dns, open, onClose, onDone }: DialogProps & { dns: string[] }) {
  const [recursive, setRecursive] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { notify } = useUi();
  const submit = async () => {
    setBusy(true); setError(null);
    try {
      const r = await api.post<{ results: Outcome[] }>('/api/objects/delete', { dns, recursive });
      const failed = r.results.filter((x) => !x.ok);
      if (failed.length) setError(new Error(failed.map((f) => `${dnName(f.dn)}: ${f.error}`).join('\n')));
      else { notify.success(`Deleted ${dns.length} object(s)`); invalidateOuCache(); onDone?.(); onClose(); }
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open={open} onClose={onClose} title={`Delete ${dns.length} object(s)?`}
      actions={<><Button appearance="primary" style={{ background: tokens.colorPaletteRedBackground3 }} disabled={busy} onClick={submit}>Delete</Button><Button onClick={onClose}>Cancel</Button></>}>
      <Text>{dns.slice(0, 8).map(dnName).join(', ')}{dns.length > 8 ? ` and ${dns.length - 8} more` : ''}</Text>
      <Text size={200}>If the AD Recycle Bin is enabled, deleted objects can be restored from Users &gt; Deleted objects.</Text>
      <Checkbox label="Also delete child objects (tree delete)" checked={recursive} onChange={(_, d) => setRecursive(!!d.checked)} />
      <ErrorBar error={error} />
    </SimpleDialog>
  );
}
