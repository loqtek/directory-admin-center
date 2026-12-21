import React, { useEffect, useState } from 'react';
import {
  Button, Card, Dropdown, Field, Input, Link, Option, Radio, RadioGroup, Spinner, Text, makeStyles, tokens,
} from '@fluentui/react-components';
import { api } from '../api.ts';
import type { CardProps } from '@fluentui/react-components';
import { ErrorBar, Info } from '../components/common.tsx';
import { CodeField } from '../components/TwoStep.tsx';
import type { Me } from '../types.ts';

const useStyles = makeStyles({
  bg: {
    minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '24px',
    background: `linear-gradient(135deg, ${tokens.colorBrandBackground2} 0%, ${tokens.colorNeutralBackground2} 60%)`,
  },
  card: { width: '440px', maxWidth: '100%', padding: '44px', boxShadow: tokens.shadow28, display: 'flex', flexDirection: 'column', gap: '16px' },
  brand: { display: 'flex', alignItems: 'center', gap: '10px', color: tokens.colorNeutralForeground3 },
  title: { fontSize: '24px', fontWeight: 600, margin: 0 },
});

interface PublicDc {
  id: number;
  name: string;
  domain: string;
  default?: boolean;
}

/** /api/public/info: what the sign-in page needs before anyone is signed in. */
interface PublicInfo {
  dcs: PublicDc[];
  default_dc?: PublicDc;
  route_by_upn?: boolean;
  picker: 'always' | 'options' | 'never';
  local_login?: boolean;
  needs_setup?: boolean;
  first_login?: boolean;
  oidc?: { enabled: boolean; display_name?: string; hide_password_login?: boolean };
}

/** Fluent's Card renders whatever element `as` names, but its types only allow 'div'. The sign-in card is the form itself, as before. */
const FormCard = Card as unknown as React.ComponentType<Omit<CardProps, 'as'> & { as: 'form'; onSubmit: (e: React.FormEvent) => void }>;

export default function Login({ onLogin }: { onLogin: (me: Me) => void }) {
  const s = useStyles();
  const [info, setInfo] = useState<PublicInfo | null>(null);
  const [form, setForm] = useState<{ username: string; password: string; kind: string; dc_id: number | null }>({ username: '', password: '', kind: 'ad', dc_id: null });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [advanced, setAdvanced] = useState(false);
  // the password was right, and this account also needs a code
  const [ticket, setTicket] = useState('');
  const [code, setCode] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [ssoError] = useState(() => {
    const e = new URLSearchParams(window.location.search).get('oidc_error');
    if (e) window.history.replaceState(null, '', '/'); // don't keep the error in the address bar
    return e;
  });

  const load = () => api.get<PublicInfo>('/api/public/info', undefined, { noAuthRedirect: true }).then((i) => {
    setInfo(i);
    if (i.needs_setup) setForm((f) => ({ ...f, kind: 'local' })); // no domain yet: only local accounts exist
    // remember the DC this browser last chose, if it still exists
    const last = Number(localStorage.getItem('adac.dc')) || null;
    if (last && i.dcs.some((d) => d.id === last)) setForm((f) => ({ ...f, dc_id: last }));
  }).catch(setError);
  useEffect(() => { load(); }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      const me = await api.post<Me>(ticket ? '/api/auth/totp' : '/api/auth/login', ticket ? { ticket, code } : form, { noAuthRedirect: true });
      if (me.totp_needed) { setTicket(me.ticket); setCode(''); return; }
      // remember where this browser actually signed in (an explicit user@domain may have overridden the picker)
      if (form.dc_id) localStorage.setItem('adac.dc', String(me.dc?.id ?? form.dc_id)); else localStorage.removeItem('adac.dc');
      onLogin(me);
    } catch (err) {
      setError(err); setCode('');
      if ((err as { status?: number }).status === 410) setTicket('');
    } finally { setBusy(false); }
  };

  const Brand = (
    <div className={s.brand}>
      <img src="/favicon.svg" width={24} height={24} alt="" />
      <Text weight="semibold">Directory Admin Center</Text>
    </div>
  );

  if (!info) return <div className={s.bg}>{error ? <ErrorBar error={error} /> : <Spinner />}</div>;

  if (ticket) {
    return (
      <div className={s.bg}>
        <FormCard className={s.card} as="form" onSubmit={submit}>
          {Brand}
          <h1 className={s.title}>Enter your code</h1>
          <Text>Open your authenticator app and enter the code for Directory Admin Center.</Text>
          <CodeField any value={code} onChange={setCode} hint="Lost your phone? Enter one of your recovery codes instead" />
          <ErrorBar error={error} title="Sign-in failed" />
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <Link onClick={() => { setTicket(''); setError(null); setForm({ ...form, password: '' }); }}>Back</Link>
            <div style={{ flex: 1 }} />
            <Button appearance="primary" type="submit" disabled={busy || code.replace(/[\s-]/g, '').length < 6}>{busy ? 'Checking…' : 'Sign in'}</Button>
          </div>
        </FormCard>
      </div>
    );
  }

  const def = info.default_dc;
  const defLabel = def ? `Default: ${def.domain} (${def.name})${info.route_by_upn ? ', or from user@domain' : ''}` : 'Default';
  const dcPicker = info.dcs.length > 1 && (
    <Field label="Sign in to">
      <Dropdown value={form.dc_id ? (() => { const d = info.dcs.find((x) => x.id === form.dc_id); return d ? `${d.domain} (${d.name})` : defLabel; })() : defLabel}
        selectedOptions={[form.dc_id ? String(form.dc_id) : '']}
        onOptionSelect={(_, d) => setForm({ ...form, dc_id: d.optionValue ? +d.optionValue : null })}>
        <Option value="" text={defLabel}>{defLabel}</Option>
        {info.dcs.map((d) => <Option key={d.id} value={String(d.id)} text={`${d.domain} (${d.name})`}>{d.domain} ({d.name}){d.default ? ' · default' : ''}</Option>)}
      </Dropdown>
    </Field>
  );

  return (
    <div className={s.bg}>
      <FormCard className={s.card} as="form" onSubmit={submit}>
        {Brand}
        <h1 className={s.title}>{info.needs_setup ? 'Welcome' : 'Sign in'}</h1>
        {info.oidc?.enabled && (
          <>
            <Button appearance="primary" size="large" onClick={() => { window.location.href = '/api/auth/oidc/login'; }}>{info.oidc.display_name || 'Sign in with SSO'}</Button>
            {ssoError && <Info intent="error" title="Single sign-on failed">{ssoError}</Info>}
            {info.oidc.hide_password_login && !showPassword ? (
              <Link onClick={() => setShowPassword(true)}>Use a password instead</Link>
            ) : (
              <Text size={200} align="center" style={{ color: tokens.colorNeutralForeground3 }}>or sign in with a password</Text>
            )}
          </>
        )}
        {(!info.oidc?.enabled || !info.oidc.hide_password_login || showPassword) && (<>
        <Text>{info.needs_setup ? 'Sign in with the local administrator account to connect or create a domain.' : form.kind === 'ad' ? 'Use your Active Directory admin account. Changes you make are recorded under your own account.' : 'Sign in with a local account of this web app.'}</Text>
        <Field label={form.kind === 'ad' ? 'Username' : 'Local username'}>
          <Input autoFocus value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })}
            placeholder={form.kind === 'ad' ? 'user@domain, DOMAIN\\user or user' : 'username'} autoComplete="username" />
        </Field>
        <Field label="Password">
          <Input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} autoComplete="current-password" />
        </Field>
        {info.picker === 'always' && form.kind === 'ad' && dcPicker}
        {info.picker !== 'always' && !advanced && form.dc_id && (
          <Text size={200}>Signing in to {(() => { const d = info.dcs.find((x) => x.id === form.dc_id); return d ? `${d.domain} (${d.name})` : ''; })()} · <Link onClick={() => setAdvanced(true)}>change</Link></Text>
        )}
        {advanced && (
          <>
            {info.local_login && (
              <Field label="Account type">
                <RadioGroup layout="horizontal" value={form.kind} onChange={(_, d) => setForm({ ...form, kind: d.value })}>
                  <Radio value="ad" label="Active Directory" />
                  <Radio value="local" label="Local account" />
                </RadioGroup>
              </Field>
            )}
            {info.picker === 'options' && dcPicker}
          </>
        )}
        {info.first_login && <Info title="First time here?">Sign in as <b>Admin</b> with the password <b>admin</b>. You set your own password right after.</Info>}
        <ErrorBar error={error} title="Sign-in failed" />
        <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
          {!info.needs_setup && (info.local_login || (info.picker === 'options' && info.dcs.length > 1)) && <Link onClick={() => setAdvanced(!advanced)}>{advanced ? 'Fewer options' : 'Sign-in options'}</Link>}
          <div style={{ flex: 1 }} />
          <Button appearance="primary" type="submit" disabled={busy || !form.username || !form.password}>{busy ? 'Signing in…' : 'Sign in'}</Button>
        </div>
        {form.kind === 'ad' && <Info>Only members of Domain Admins, Enterprise Admins, Administrators or an allowed admin group can sign in.</Info>}
        </>)}
      </FormCard>
    </div>
  );
}
