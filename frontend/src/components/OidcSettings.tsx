import React, { useEffect, useState } from 'react';
import { Badge, Button, Card, CardHeader, Checkbox, Field, Spinner, Switch, Text, Textarea, tokens } from '@fluentui/react-components';
import { CopyRegular, PlugConnectedRegular, SaveRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { ErrorBar, Info, KeyValues, Loading, SelectField, TextField, useAsync, useUi } from './common.tsx';
import { copyText } from '../util.ts';
import type { Role } from './RolesSettings.tsx';

const lines = (a: string[] | undefined) => (a || []).join('\n');
const toList = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

/** /api/settings/oidc: group lists come as arrays, and are edited as one-per-line text. */
interface OidcConfig {
  enabled: boolean;
  display_name: string;
  issuer: string;
  client_id: string;
  client_secret: string;
  has_client_secret?: boolean;
  scopes: string;
  username_claim: string;
  groups_claim: string;
  verify_tls: boolean;
  ca_cert: string;
  public_url: string;
  redirect_uri: string;
  default_role: string;
  hide_password_login: boolean;
  service_account?: boolean;
  admin_groups: string[];
  operator_groups: string[];
  readonly_groups: string[];
  role_mappings: { role: string; groups: string[] }[];
}

type OidcForm = Omit<OidcConfig, 'admin_groups' | 'operator_groups' | 'readonly_groups' | 'role_mappings'> & {
  admin_groups: string; operator_groups: string; readonly_groups: string;
  role_mappings: { role: string; groups: string }[];
};

interface ProviderTest {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint?: string;
  signing_keys: number;
  warnings: string[];
}

export default function OidcSettings() {
  const { data, loading, error, reload } = useAsync(() => api.get<OidcConfig>('/api/settings/oidc'), []);
  const rolesQ = useAsync(() => api.get<{ roles: Role[] }>('/api/settings/roles'), []);
  const customRoles = (rolesQ.data?.roles || []).filter((r) => !r.builtin);
  const [v, setV] = useState<OidcForm | null>(null);
  const [test, setTest] = useState<ProviderTest | null>(null);
  const [busy, setBusy] = useState('');
  const [err, setErr] = useState<unknown>(null);
  const { notify } = useUi();
  useEffect(() => {
    if (data) setV({ ...data, client_secret: '', admin_groups: lines(data.admin_groups), operator_groups: lines(data.operator_groups), readonly_groups: lines(data.readonly_groups),
      role_mappings: (data.role_mappings || []).map((m) => ({ role: m.role, groups: lines(m.groups) })) });
  }, [data]);
  if (loading && !v) return <Loading />;
  if (error) return <ErrorBar error={error} />;
  if (!v || !data) return null;
  const set = <K extends keyof OidcForm>(k: K) => (x: OidcForm[K]) => setV({ ...v, [k]: x });
  const body = () => ({ ...v, admin_groups: toList(v.admin_groups), operator_groups: toList(v.operator_groups), readonly_groups: toList(v.readonly_groups),
    role_mappings: (v.role_mappings || []).filter((m) => m.role).map((m) => ({ role: m.role, groups: toList(m.groups) })) });
  const setMapping = (i: number, patch: Partial<OidcForm['role_mappings'][number]>) => setV({ ...v, role_mappings: v.role_mappings.map((m, j) => (j === i ? { ...m, ...patch } : m)) });
  const save = async () => {
    setBusy('save'); setErr(null);
    try { await api.put('/api/settings/oidc', body()); notify.success('Single sign-on settings saved'); reload(); } catch (e) { setErr(e); } finally { setBusy(''); }
  };
  const runTest = async () => {
    setBusy('test'); setErr(null); setTest(null);
    try { setTest(await api.post<ProviderTest>('/api/settings/oidc/test', body())); } catch (e) { setErr(e); } finally { setBusy(''); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, maxWidth: 860 }}>
      <Info title="How single sign-on works here">
        People sign in at your OpenID Connect provider (authentik, Keycloak, Entra ID, Okta…). Their console role comes from the
        groups the provider sends. The provider does not share AD passwords, so — like local console users — SSO users make AD changes
        <b> through the service account</b>; the audit log records the real person ("oidc:name via service account").
        Signing in with an AD password stays available for actions that must run as yourself.
      </Info>
      {!data.service_account && <Info intent="warning" title="No service account configured">SSO users will be able to sign in but not change anything in AD until you set one (Settings &gt; Service account).</Info>}

      <Card>
        <CardHeader header={<Text weight="semibold">1. Register the console at your provider</Text>} />
        <Text>Create an OAuth2/OpenID application (in authentik: Applications &gt; Providers &gt; OAuth2/OpenID Provider, client type <b>Confidential</b>) with this redirect URI:</Text>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <code style={{ padding: '6px 10px', background: tokens.colorNeutralBackground3, borderRadius: 4, wordBreak: 'break-all' }}>{data.redirect_uri}</code>
          <Button size="small" icon={<CopyRegular />} onClick={() => { copyText(data.redirect_uri); notify.success('Copied'); }}>Copy</Button>
        </div>
        <TextField label="Public URL of this console (only if it differs from what your browser uses now)" value={v.public_url} onChange={set('public_url')}
          placeholder="https://adac.corp.example.com:8443" hint="Used to build the redirect URI, e.g. behind a reverse proxy." />
        <Text size={200}>Include the <b>groups</b> in the ID token or userinfo (authentik: add the "groups" scope / property mapping to the provider).</Text>
      </Card>

      <Card>
        <CardHeader header={<Text weight="semibold">2. Provider details</Text>} />
        <Switch label="Enable sign-in with OpenID Connect" checked={!!v.enabled} onChange={(_, d) => set('enabled')(!!d.checked)} />
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12 }}>
          <TextField label="Button text" value={v.display_name} onChange={set('display_name')} placeholder="Sign in with authentik" />
          <TextField label="Issuer URL" required value={v.issuer} onChange={set('issuer')} placeholder="https://auth.example.com/application/o/adac/"
            hint="authentik: the provider's 'OpenID Configuration Issuer'." />
          <TextField label="Client ID" required value={v.client_id} onChange={set('client_id')} />
          <TextField label="Client secret" type="password" value={v.client_secret} onChange={set('client_secret')}
            placeholder={data.has_client_secret ? '•••••••• (saved, leave empty to keep)' : ''} />
          <TextField label="Scopes" value={v.scopes} onChange={set('scopes')} />
          <TextField label="Username claim" value={v.username_claim} onChange={set('username_claim')} hint="preferred_username, email or upn" />
          <TextField label="Groups claim" value={v.groups_claim} onChange={set('groups_claim')} />
        </div>
        <Checkbox label="Verify the provider's TLS certificate" checked={!!v.verify_tls} onChange={(_, d) => set('verify_tls')(!!d.checked)} />
        {v.verify_tls && (
          <Field label="CA certificate for the provider (PEM, optional)" hint="Needed if your provider uses an internal CA (for example your own root CA).">
            <Textarea rows={3} value={v.ca_cert} onChange={(e) => set('ca_cert')(e.target.value)} textarea={{ spellCheck: false, style: { fontFamily: 'monospace', fontSize: 11 } }} />
          </Field>
        )}
        <div>
          <Button icon={busy === 'test' ? <Spinner size="extra-tiny" /> : <PlugConnectedRegular />} disabled={!!busy || !v.issuer} onClick={runTest}>{busy === 'test' ? 'Contacting provider…' : 'Test provider'}</Button>
        </div>
        {test && (
          <Info intent={test.warnings.length ? 'warning' : 'success'} title={`Provider found: ${test.issuer}`}>
            <KeyValues items={[['Authorize', test.authorization_endpoint], ['Token', test.token_endpoint], ['Userinfo', test.userinfo_endpoint || '—'], ['Signing keys', test.signing_keys]]} />
            {test.warnings.map((w) => <div key={w}>⚠ {w}</div>)}
          </Info>
        )}
      </Card>

      <Card>
        <CardHeader header={<Text weight="semibold">3. Who gets which role</Text>}
          description="Group names (or IDs) exactly as the provider sends them, one per line. The first matching role wins: Admin, then Operator, then Read-only." />
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
          <Field label={<span><Badge appearance="tint" color="danger">Admin</Badge> console settings + AD</span>}><Textarea rows={3} value={v.admin_groups} onChange={(e) => set('admin_groups')(e.target.value)} placeholder="adac-admins" /></Field>
          <Field label={<span><Badge appearance="tint" color="brand">Operator</Badge> manage AD</span>}><Textarea rows={3} value={v.operator_groups} onChange={(e) => set('operator_groups')(e.target.value)} placeholder="helpdesk" /></Field>
          <Field label={<span><Badge appearance="tint">Read-only</Badge> browse</span>}><Textarea rows={3} value={v.readonly_groups} onChange={(e) => set('readonly_groups')(e.target.value)} /></Field>
        </div>
        <Text weight="semibold">Custom roles</Text>
        <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Checked after Admin and before Operator / Read-only, in this order. Create roles in Settings &gt; Roles.</Text>
        {(v.role_mappings || []).map((m, i) => (
          <div key={i} style={{ display: 'grid', gridTemplateColumns: '220px 1fr auto', gap: 12, alignItems: 'start' }}>
            <SelectField label="Role" value={m.role} onChange={(x) => setMapping(i, { role: x })} options={customRoles.map((r) => ({ value: r.id, label: r.name }))} />
            <Field label="Groups (one per line)"><Textarea rows={2} value={m.groups} onChange={(e) => setMapping(i, { groups: e.target.value })} /></Field>
            <Button style={{ marginTop: 24 }} appearance="subtle" onClick={() => setV({ ...v, role_mappings: v.role_mappings.filter((_, j) => j !== i) })}>Remove</Button>
          </div>
        ))}
        <div><Button size="small" disabled={!customRoles.length} onClick={() => setV({ ...v, role_mappings: [...(v.role_mappings || []), { role: customRoles[0]?.id || '', groups: '' }] })}>
          {customRoles.length ? 'Add a mapping for a custom role' : 'No custom roles yet (Settings > Roles)'}</Button></div>
        <SelectField label="Everyone else who signs in" value={v.default_role || ''} onChange={set('default_role')}
          options={[{ value: '', label: 'Is refused (recommended)' }, ...(rolesQ.data?.roles || []).filter((r) => r.id !== 'admin').map((r) => ({ value: r.id, label: `Gets the ${r.name} role` }))]} />
        <Checkbox label="Show only the SSO button on the sign-in page (password sign-in stays reachable under 'Use a password instead')"
          checked={!!v.hide_password_login} disabled={!v.enabled} onChange={(_, d) => set('hide_password_login')(!!d.checked)} />
      </Card>
      <ErrorBar error={err} />
      <div><Button appearance="primary" icon={busy === 'save' ? <Spinner size="extra-tiny" /> : <SaveRegular />} disabled={!!busy} onClick={save}>Save</Button></div>
    </div>
  );
}
