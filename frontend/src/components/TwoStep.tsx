import React, { useEffect, useState } from 'react';
import { Badge, Button, Card, CardHeader, Field, Input, Radio, RadioGroup, Spinner, Text, tokens } from '@fluentui/react-components';
import { ArrowDownloadRegular, CopyRegular, SaveRegular } from '@fluentui/react-icons';
import { useAuth } from '../App.tsx';
import { api, setCsrf } from '../api.ts';
import { DataTable, ErrorBar, Info, Loading, Mono, SimpleDialog, TextField, useAsync, useUi } from './common.tsx';
import { copyText, download, fmtTs } from '../util.ts';
import type { Me } from '../types.ts';

const col: React.CSSProperties = { display: 'flex', flexDirection: 'column', gap: 16 };

/** The six-digit code. Phones offer number keys, and browsers may fill it in. */
export function CodeField({ value, onChange, label = 'Code from your app', hint, any }: { value: string; onChange: (v: string) => void; label?: string; hint?: string; any?: boolean }) {
  return (
    <Field label={label} hint={hint}>
      <Input autoFocus value={value} onChange={(_, d) => onChange(d.value)} inputMode={any ? 'text' : 'numeric'} autoComplete="one-time-code" maxLength={any ? 20 : 7}
        style={{ fontFamily: tokens.fontFamilyMonospace, maxWidth: 220 }} />
    </Field>
  );
}

export function RecoveryCodes({ codes }: { codes: string[] }) {
  const { notify } = useUi();
  const text = codes.join('\n');
  return (
    <>
      <Info intent="warning" title="Save these recovery codes">If you lose your phone, each of these lets you in once. They aren't shown again, so keep them somewhere safe that isn't your phone.</Info>
      <Mono>{text}</Mono>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button size="small" icon={<CopyRegular />} onClick={async () => { if (await copyText(text)) notify.success('Copied'); }}>Copy</Button>
        <Button size="small" icon={<ArrowDownloadRegular />} onClick={() => download('directory-admin-center-recovery-codes.txt', `Directory Admin Center recovery codes\nEach code works once.\n\n${text}\n`, 'text/plain')}>Download</Button>
      </div>
    </>
  );
}

/** Scan, confirm, save the recovery codes. forced: right after signing in, so the password isn't asked again. */
export function SetupTotp({ forced, onDone }: { forced?: boolean; onDone: () => void }) {
  const { setMe } = useAuth();
  const [pw, setPw] = useState('');
  const [setup, setSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [code, setCode] = useState('');
  const [done, setDone] = useState<{ me: Me; codes: string[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const run = async (fn: () => Promise<void>) => { setBusy(true); setError(null); try { await fn(); } catch (e) { setError(e); } finally { setBusy(false); } };
  const start = () => run(async () => setSetup(await api.post('/api/auth/totp/setup', { password: pw })));
  useEffect(() => { if (forced) start(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const confirm = () => run(async () => {
    const { recovery_codes, ...me } = await api.post<Me & { recovery_codes: string[] }>('/api/auth/totp/enable', { code });
    setCsrf(me.csrf); setDone({ me: me as Me, codes: recovery_codes });
  });
  if (done) {
    return <div style={col}><RecoveryCodes codes={done.codes} /><div><Button appearance="primary" onClick={() => { setMe(done.me); onDone(); }}>I saved them</Button></div></div>;
  }
  if (!setup) {
    return forced ? <>{busy && <Spinner size="small" />}<ErrorBar error={error} /></> : (
      <form style={col} onSubmit={(e) => { e.preventDefault(); start(); }}>
        <TextField label="Your password" type="password" value={pw} onChange={setPw} autoComplete="current-password" autoFocus />
        <ErrorBar error={error} />
        <div><Button appearance="primary" type="submit" disabled={busy || !pw}>Continue</Button></div>
      </form>
    );
  }
  return (
    <form style={col} onSubmit={(e) => { e.preventDefault(); confirm(); }}>
      <Text>1. Scan this with an authenticator app, such as Google Authenticator, Microsoft Authenticator, Aegis or a password manager.</Text>
      <img src={setup.qr} alt="QR code for your authenticator app" width={200} height={200} style={{ borderRadius: 4, border: `1px solid ${tokens.colorNeutralStroke2}` }} />
      <Text size={200}>Can't scan it? Enter this key: <code style={{ userSelect: 'all', overflowWrap: 'anywhere' }}>{setup.secret.replace(/(.{4})/g, '$1 ').trim()}</code></Text>
      <Text>2. Enter the code the app shows.</Text>
      <CodeField value={code} onChange={setCode} />
      <ErrorBar error={error} />
      <div><Button appearance="primary" type="submit" disabled={busy || code.replace(/\s/g, '').length !== 6}>{busy ? 'Checking…' : 'Turn on'}</Button></div>
    </form>
  );
}

/** Account menu > Two-step sign-in. */
export function TwoStepDialog({ onClose }: { onClose: () => void }) {
  const { setMe } = useAuth();
  const q = useAsync(() => api.get<{ on: boolean; recovery_left: number; required: boolean }>('/api/auth/totp'), []);
  const [mode, setMode] = useState<'view' | 'setup' | 'codes' | 'off'>('view');
  const [pw, setPw] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const { notify } = useUi();
  const d = q.data;
  const confirm = async (e: React.FormEvent) => {
    e.preventDefault(); setError(null);
    try {
      if (mode === 'codes') setCodes((await api.post<{ recovery_codes: string[] }>('/api/auth/totp/recovery', { password: pw })).recovery_codes);
      else { setMe(await api.post<Me>('/api/auth/totp/disable', { password: pw })); notify.success('Two-step sign-in is off'); onClose(); }
    } catch (x) { setError(x); }
  };
  return (
    <SimpleDialog open title="Two-step sign-in" onClose={onClose} actions={<Button onClick={onClose}>Close</Button>}>
      <ErrorBar error={q.error} />
      {!d && q.loading && <Loading />}
      {d && mode === 'view' && (
        <>
          {d.on ? <Info intent="success" title="On">Signing in takes your password and a code from your app. {d.recovery_left} recovery code{d.recovery_left === 1 ? '' : 's'} left.</Info>
            : <Text>Ask for a code from an app on your phone as well as your password. Someone who learns your password then still can't sign in here.</Text>}
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <Button appearance={d.on ? 'secondary' : 'primary'} onClick={() => setMode('setup')}>{d.on ? 'Move to another phone' : 'Set it up'}</Button>
            {d.on && <Button onClick={() => setMode('codes')}>New recovery codes</Button>}
            {d.on && !d.required && <Button onClick={() => setMode('off')}>Turn off</Button>}
          </div>
          <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>This protects only this console. Signing in to Windows and other services doesn't change.</Text>
        </>
      )}
      {mode === 'setup' && <SetupTotp onDone={onClose} />}
      {(mode === 'codes' || mode === 'off') && !codes && (
        <form style={col} onSubmit={confirm}>
          <Text>{mode === 'codes' ? 'The old recovery codes stop working.' : 'After this, your password alone is enough to sign in.'}</Text>
          <TextField label="Your password" type="password" value={pw} onChange={setPw} autoComplete="current-password" autoFocus />
          <ErrorBar error={error} />
          <div><Button appearance="primary" type="submit" disabled={!pw}>{mode === 'codes' ? 'Make new codes' : 'Turn off'}</Button></div>
        </form>
      )}
      {codes && <RecoveryCodes codes={codes} />}
    </SimpleDialog>
  );
}

// ------------------------------------------------------------------ Settings > Sign-in
interface TotpAccount { key: string; name: string; kind: 'ad' | 'local'; created: number; used: number; recovery_left: number }

export function TwoStepSettings() {
  const q = useAsync(() => api.get<{ required: boolean; accounts: TotpAccount[] }>('/api/settings/totp'), []);
  const { me } = useAuth();
  const [required, setRequired] = useState(false);
  const { notify, confirm } = useUi();
  useEffect(() => { if (q.data) setRequired(q.data.required); }, [q.data]);
  const save = async () => { try { await api.put('/api/settings/totp', { required }); notify.success('Sign-in settings saved'); q.reload(); } catch (e) { notify.error(e); } };
  const reset = async (a: TotpAccount) => {
    if (!(await confirm({ title: `Remove two-step sign-in for ${a.name}`, danger: true, confirmLabel: 'Remove', message: 'Do this only if you know it\'s really them asking. They can then sign in with just their password' + (q.data?.required ? ', and have to set it up again right after.' : '.') }))) return;
    try { await api.post('/api/settings/totp/reset', { key: a.key }); notify.success(`Removed for ${a.name}`); q.reload(); } catch (e) { notify.error(e); }
  };
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">Two-step sign-in (TOTP)</Text>} description="A code from an authenticator app on top of the password, for AD and local accounts" />
      <ErrorBar error={q.error} />
      <RadioGroup value={required ? 'yes' : 'no'} onChange={(_, d) => setRequired(d.value === 'yes')}>
        <Radio value="no" label="Optional: everyone decides for themselves (account menu, top right)" />
        <Radio value="yes" label="Required: whoever hasn't set it up has to at their next sign-in" />
      </RadioGroup>
      {required && !me.totp && me.kind !== 'oidc' && <Info>You don't have it yourself yet. You'll be asked to set it up at your next sign-in.</Info>}
      <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Single sign-on isn't affected: that provider decides about its own second step.</Text>
      <div><Button appearance="primary" icon={<SaveRegular />} onClick={save}>Save</Button></div>
      {!!q.data?.accounts.length && (
        <DataTable compact rows={q.data.accounts} getKey={(a) => a.key} columns={[
          { key: 'name', label: 'Uses it', render: (a) => <span>{a.name} {a.kind === 'local' && <Badge size="small" appearance="outline">local</Badge>}</span> },
          { key: 'used', label: 'Last code', render: (a) => fmtTs(a.used) },
          { key: 'recovery_left', label: 'Recovery codes left' },
          { key: 'x', label: '', render: (a) => <Button size="small" onClick={() => reset(a)}>Lost phone…</Button> },
        ]} />
      )}
    </Card>
  );
}
