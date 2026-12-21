import React, { useEffect, useState } from 'react';
import { Button, Card, CardHeader, Checkbox, Spinner, Text, tokens } from '@fluentui/react-components';
import { ArrowUploadRegular, CopyRegular, LinkRegular, PlugConnectedRegular, PlugDisconnectedRegular } from '@fluentui/react-icons';
import { useAuth } from '../App.tsx';
import { api } from '../api.ts';
import { ErrorBar, Info, KeyValues, Loading, Mono, ObjectPicker, SelectField, TextField, useAsync, useUi } from './common.tsx';
import { copyText } from '../util.ts';
import type { DcConfig } from '../types.ts';

const grid: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12, alignItems: 'start' };
const col: React.CSSProperties = { display: 'flex', flexDirection: 'column', gap: 16, maxWidth: 860 };

function useRun() {
  const [busy, setBusy] = useState('');
  const [error, setError] = useState<unknown>(null);
  const run = async (what: string, fn: () => Promise<void>) => { setBusy(what); setError(null); try { await fn(); } catch (e) { setError(e); } finally { setBusy(''); } };
  const icon = (what: string, i: React.ReactElement) => (busy === what ? <Spinner size="extra-tiny" /> : i);
  return { busy, error, run, icon };
}

// ================================================================== Google Workspace
interface GoogleConfig { enabled: boolean; admin: string; client_email: string; client_id: string; has_key: boolean; scopes: string[] }

export function GoogleSettings() {
  const q = useAsync(() => api.get<GoogleConfig>('/api/settings/google'), []);
  const { refresh } = useAuth();
  const { notify, confirm } = useUi();
  const [who, setWho] = useState('');
  const { busy, error, run, icon } = useRun();
  const d = q.data;
  useEffect(() => { if (d) setWho(d.admin); }, [d]);
  if (q.error) return <ErrorBar error={q.error} />;
  if (!d) return <Loading />;
  const upload = (f: File) => run('key', async () => { q.setData(await api.put('/api/settings/google', { admin: who, key_file: await f.text() })); notify.success('Key file saved'); await refresh(); });
  const connect = () => run('connect', async () => {
    await api.put('/api/settings/google', { admin: who });
    const r = await api.post<{ name: string }>('/api/settings/google/connect');
    await q.reload(); await refresh(); notify.success(`Connected to ${r.name}`);
  });
  const off = async () => {
    if (await confirm({ title: 'Disconnect Google', danger: true, confirmLabel: 'Disconnect', message: 'The console forgets the key. Google accounts aren\'t changed. Also delete the service account\'s key at Google if you don\'t need it any more.' }))
      run('off', async () => { q.setData(await api.post('/api/settings/google/disconnect')); await refresh(); });
  };
  const copy = (t: string) => async () => { if (await copyText(t)) notify.success('Copied'); };
  return (
    <div style={col}>
      {d.enabled ? <Info intent="success" title="Connected">Google accounts can be managed under Google Workspace, and created together with AD users.</Info>
        : <Info title="Optional: only for organizations with Google Workspace">Without it, the console never contacts Google. It needs Google Workspace (or Cloud Identity) on your own domain; ordinary @gmail.com accounts can't be created by any program.</Info>}
      <Card>
        <CardHeader header={<Text weight="semibold">1. Make a service account</Text>} description="In the Google Cloud console (console.cloud.google.com)" />
        <Text>Choose or create a project and enable the <b>Admin SDK API</b>. Then IAM &amp; Admin &gt; <b>Service accounts</b> &gt; Create. It needs no roles there. Open it, go to <b>Keys</b> &gt; Add key &gt; Create new key &gt; <b>JSON</b>, and upload that file here:</Text>
        <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
          <Button icon={icon('key', <ArrowUploadRegular />)} disabled={!!busy} onClick={() => document.getElementById('google-key')?.click()}>{d.has_key ? 'Replace the key file' : 'Upload the key file'}</Button>
          <input id="google-key" type="file" accept=".json,application/json" hidden onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ''; if (f) upload(f); }} />
          {d.has_key && <Text>{d.client_email}</Text>}
        </div>
        <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>It's stored encrypted. Delete the downloaded file afterwards.</Text>
      </Card>
      <Card>
        <CardHeader header={<Text weight="semibold">2. Allow it to manage accounts</Text>} description="In the Google Admin console (admin.google.com), as a super administrator" />
        <Text>Security &gt; Access and data control &gt; <b>API controls</b> &gt; Manage domain-wide delegation &gt; <b>Add new</b>. Enter this client ID and these scopes:</Text>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}><Text>Client ID: <b>{d.client_id || 'upload the key file first'}</b></Text>{d.client_id && <Button size="small" icon={<CopyRegular />} onClick={copy(d.client_id)}>Copy</Button>}</div>
        <Mono>{d.scopes.join(',\n')}</Mono>
        <div><Button size="small" icon={<CopyRegular />} onClick={copy(d.scopes.join(','))}>Copy the scopes</Button></div>
      </Card>
      <Card>
        <CardHeader header={<Text weight="semibold">3. Who it acts for</Text>} />
        <TextField label="Google administrator" value={who} onChange={setWho} placeholder="admin@example.com" hint="The console can do no more than this person. A separate account with only the User Management Admin role is safest; it can't touch administrators." />
      </Card>
      <ErrorBar error={error} />
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button appearance="primary" icon={icon('connect', <PlugConnectedRegular />)} disabled={!!busy || !d.has_key || !who.trim()} onClick={connect}>{busy === 'connect' ? 'Contacting Google…' : d.enabled ? 'Check the connection' : 'Connect'}</Button>
        {(d.enabled || d.has_key) && <Button icon={icon('off', <PlugDisconnectedRegular />)} disabled={!!busy} onClick={off}>Disconnect</Button>}
      </div>
    </div>
  );
}

// ================================================================== Stalwart
interface StalwartConfig { enabled: boolean; url: string; verify_tls: boolean; has_key: boolean; linked: boolean | null; domains: string[]; error: string; bind_user: string }

function LinkCard({ d, onDone }: { d: StalwartConfig; onDone: () => void }) {
  const { me } = useAuth();
  const { notify, confirm } = useUi();
  const dcs = useAsync(() => api.get<DcConfig[]>('/api/settings/dcs'), []);
  const [v, setV] = useState({ admin: '', password: '', dc_id: '', person_dn: me.kind === 'ad' ? me.dn || '' : '', person_password: '', own: false, bind_user: '', bind_password: '' });
  const [result, setResult] = useState<{ steps: string[]; warnings: string[]; administrator: string } | null>(null);
  const { busy, error, run, icon } = useRun();
  const set = (k: keyof typeof v) => (x: string) => setV((p) => ({ ...p, [k]: x }));
  const mine = (dcs.data || []).filter((x) => x.enabled !== false && (!me.dc || x.domain.toLowerCase() === me.dc.domain.toLowerCase()));
  const dc = v.dc_id || String(me.dc?.id ?? mine[0]?.id ?? '');
  const link = async () => {
    if (!(await confirm({ title: 'Link the mail server to AD', confirmLabel: 'Link', message: 'From then on:\n• People sign in to their email with their AD password.\n• Passwords kept by the mail server itself stop working, also its current administrator\'s.\n• The person you chose is the mail server\'s administrator.\n\nMail and mailboxes stay. If the check at the end fails, everything is put back.' }))) return;
    run('link', async () => {
      setResult(await api.post('/api/settings/stalwart/link', { admin: v.admin, password: v.password, dc_id: Number(dc), person_dn: v.person_dn, person_password: v.person_password, bind_user: v.own ? v.bind_user : '', bind_password: v.own ? v.bind_password : '' }));
      notify.success('Linked to AD'); onDone();
    });
  };
  const unlink = async () => {
    if (!(await confirm({ title: 'Stop using AD', danger: true, confirmLabel: 'Unlink', message: 'The mail server goes back to its own passwords. People who only ever used their AD password can\'t sign in to their email until you set one for them. Make sure you know the password of an administrator the mail server had before.' }))) return;
    run('link', async () => { await api.post('/api/settings/stalwart/unlink', { admin: v.admin, password: v.password }); notify.success('The mail server uses its own passwords again'); setResult(null); onDone(); });
  };
  const who = <div style={grid}>
    <TextField label="Mail server administrator" value={v.admin} onChange={set('admin')} placeholder={`admin@${d.domains[0] || 'example.com'}`} hint={d.linked ? 'Someone from AD who administers it' : 'As you sign in to Stalwart now'} autoComplete="off" />
    <TextField label="Their password" type="password" value={v.password} onChange={set('password')} autoComplete="new-password" hint="Used now, not stored" />
  </div>;
  if (d.linked) {
    return (
      <Card>
        <CardHeader header={<Text weight="semibold">Accounts and passwords come from AD</Text>} description="An AD user with an email address has a mailbox, with one password for both" />
        {result && <Info intent={result.warnings.length ? 'warning' : 'success'} title="Linked">{result.steps.map((x) => <div key={x}>✓ {x}</div>)}{result.warnings.map((x) => <div key={x}>⚠ {x}</div>)}<div>Sign in to Stalwart's own admin as {result.administrator}, with the AD password.</div></Info>}
        <details><summary style={{ cursor: 'pointer' }}>Stop using AD</summary><div style={{ display: 'flex', flexDirection: 'column', gap: 12, marginTop: 12 }}>{who}<ErrorBar error={error} /><div><Button disabled={!!busy || !v.admin || !v.password} onClick={unlink}>Unlink</Button></div></div></details>
      </Card>
    );
  }
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">Use AD accounts for email (recommended)</Text>} description="One password for Windows and email. Otherwise the console creates separate mail accounts with their own passwords." />
      {who}
      <div style={grid}>
        <ObjectPicker label="New administrator, from AD" types="user" value={v.person_dn} onChange={(x) => set('person_dn')(x || '')} hint={`Needs an email address in AD ending in ${d.domains.map((x) => `@${x}`).join(' or ')}`} />
        <TextField label="Their AD password" type="password" value={v.person_password} onChange={set('person_password')} autoComplete="new-password" hint="To check that it works. Not stored" />
      </div>
      <SelectField label="Domain controller the mail server asks" value={dc} onChange={set('dc_id')} options={mine.map((x) => ({ value: String(x.id), label: `${x.name} (${x.host})` }))} hint="The mail server has to be able to look up this name and reach it over LDAPS (636)" />
      <Checkbox label={`Make an account for it to look people up (${d.bind_user}, without any rights)`} checked={!v.own} onChange={(_, x) => setV({ ...v, own: !x.checked })} />
      {v.own && <div style={grid}><TextField label="AD account to use" value={v.bind_user} onChange={set('bind_user')} placeholder="svc-mail" /><TextField label="Its password" type="password" value={v.bind_password} onChange={set('bind_password')} autoComplete="new-password" /></div>}
      <ErrorBar error={error} />
      <div><Button appearance="primary" icon={icon('link', <LinkRegular />)} disabled={!!busy || !v.admin || !v.password || !v.person_dn || !v.person_password || !dc} onClick={link}>{busy === 'link' ? 'Linking and checking…' : 'Link to AD'}</Button></div>
    </Card>
  );
}

export function StalwartSettings() {
  const q = useAsync(() => api.get<StalwartConfig>('/api/settings/stalwart'), []);
  const { refresh } = useAuth();
  const { notify, confirm } = useUi();
  const [v, setV] = useState({ url: '', verify_tls: true, admin: '', password: '' });
  const { busy, error, run, icon } = useRun();
  const d = q.data;
  useEffect(() => { if (d) setV((p) => ({ ...p, url: d.url || p.url, verify_tls: d.verify_tls, password: '' })); }, [d]);
  if (q.error) return <ErrorBar error={q.error} />;
  if (!d) return <Loading />;
  const connect = () => run('connect', async () => {
    q.setData(await api.post('/api/settings/stalwart/connect', v));
    await refresh(); notify.success('Connected to the mail server');
  });
  const off = async () => {
    if (await confirm({ title: 'Disconnect the mail server', danger: true, confirmLabel: 'Disconnect', message: 'The console forgets its key. Mail, accounts and the link to AD stay as they are. Also delete the account directory-admin-center in Stalwart\'s admin.' }))
      run('off', async () => { q.setData(await api.post('/api/settings/stalwart/disconnect')); await refresh(); });
  };
  const creds = !!v.admin && !!v.password;
  return (
    <div style={col}>
      {d.enabled ? <Info intent={d.error ? 'warning' : 'success'} title={d.error ? 'Connected, but not reachable right now' : 'Connected'}>{d.error || `${d.url} · ${d.domains.map((x) => `@${x}`).join(', ')}`}</Info>
        : <Info title="Optional: for your own Stalwart mail server">Gives new AD users a mailbox on it. It needs Stalwart 1.0 or later that has finished its own first setup.</Info>}
      <Card>
        <CardHeader header={<Text weight="semibold">Connection</Text>} />
        <TextField label="Address" value={v.url} onChange={(x) => setV({ ...v, url: x })} placeholder="https://mail.example.com" hint="Where Stalwart's own admin page is" />
        <Checkbox label="Check its certificate (root CAs under Certificates count as trusted)" checked={v.verify_tls} onChange={(_, x) => setV({ ...v, verify_tls: !!x.checked })} />
        {!v.verify_tls && <Info intent="warning">Someone on the network between the two could then pretend to be the mail server and read passwords.</Info>}
        <div style={grid}>
          <TextField label="Mail server administrator" value={v.admin} onChange={(x) => setV({ ...v, admin: x })} placeholder="admin@example.com" autoComplete="off" />
          <TextField label="Password" type="password" value={v.password} onChange={(x) => setV({ ...v, password: x })} autoComplete="new-password" hint="Used now, not stored" />
        </div>
        <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>The console makes itself an account there (directory-admin-center) that can manage ordinary accounts, but no administrators, and can't read anyone's mail.</Text>
        <ErrorBar error={error} />
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Button appearance={d.enabled ? 'secondary' : 'primary'} icon={icon('connect', <PlugConnectedRegular />)} disabled={!!busy || !v.url || !(creds || (d.has_key && v.url === d.url))} onClick={connect}>{busy === 'connect' ? 'Connecting…' : d.enabled ? 'Connect again' : 'Connect'}</Button>
          {d.enabled && <Button icon={icon('off', <PlugDisconnectedRegular />)} disabled={!!busy} onClick={off}>Disconnect</Button>}
        </div>
      </Card>
      {d.enabled && !d.error && <LinkCard d={d} onDone={() => { q.reload(); refresh(); }} />}
      {d.enabled && d.linked === false && <KeyValues items={[['New accounts', 'Separate, with their own password']]} />}
    </div>
  );
}
