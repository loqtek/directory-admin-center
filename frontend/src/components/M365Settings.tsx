import React, { useEffect, useState } from 'react';
import { Badge, Button, Card, CardHeader, Radio, RadioGroup, Spinner, Text, tokens } from '@fluentui/react-components';
import { ArrowDownloadRegular, CertificateRegular, PlugConnectedRegular, PlugDisconnectedRegular, SaveRegular } from '@fluentui/react-icons';
import { useAuth } from '../App.tsx';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, KeyValues, Loading, SelectField, TextField, useAsync, useUi } from './common.tsx';
import { download, fmtDate } from '../util.ts';

interface Cert { sha1: string; not_after: string }

interface Feature {
  label: string;
  permission: string;
  required: boolean;
  note: string;
  /** null when Microsoft didn't say which permissions the app has. */
  ok?: boolean | null;
}

/** /api/settings/m365 */
interface MsSettings {
  enabled: boolean;
  cloud: string;
  tenant: string;
  client_id: string;
  auth: 'cert' | 'secret';
  usage_location: string;
  has_secret: boolean;
  cert: Cert | null;
  next_cert: Cert | null;
  clouds: { id: string; label: string }[];
  features: Feature[];
}

interface ConnectResult {
  connected: boolean;
  problem: string;
  org: string;
  synced: boolean;
  features: Feature[];
  note: string;
  extra: string[];
}

const grid: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12, alignItems: 'start' };

export default function M365Settings() {
  const q = useAsync(() => api.get<MsSettings>('/api/settings/m365'), []);
  const { refresh } = useAuth();
  const { notify, confirm } = useUi();
  const [v, setV] = useState({ cloud: 'global', tenant: '', client_id: '', auth: 'cert', secret: '', usage_location: '' });
  const [busy, setBusy] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<ConnectResult | null>(null);
  const d = q.data;
  useEffect(() => { if (d) setV({ cloud: d.cloud, tenant: d.tenant, client_id: d.client_id, auth: d.auth, secret: '', usage_location: d.usage_location }); }, [d]);
  if (q.error) return <ErrorBar error={q.error} />;
  if (!d) return <Loading />;
  const set = (k: keyof typeof v) => (x: string) => { setV((p) => ({ ...p, [k]: x })); setResult(null); };
  const run = async (what: string, fn: () => Promise<unknown>) => {
    setBusy(what); setError(null);
    try { await fn(); } catch (e) { setError(e); } finally { setBusy(''); }
  };
  const save = () => api.put<MsSettings>('/api/settings/m365', v);
  const makeCert = () => run('cert', async () => {
    await save();
    await api.post('/api/settings/m365/certificate');
    const c = await api.get<{ filename: string; pem: string }>('/api/settings/m365/certificate');
    download(c.filename, c.pem);
    await q.reload();
    notify.success('Certificate created', 'Upload the downloaded file to the app in Entra');
  });
  const connect = () => run('connect', async () => {
    await save();
    setResult(null);
    const r = await api.post<ConnectResult>('/api/settings/m365/connect');
    setResult(r);
    await q.reload();
    await refresh();
    if (r.connected) notify.success(`Connected to ${r.org}`);
  });
  const disconnect = async () => {
    if (!(await confirm({ title: 'Disconnect Microsoft 365', danger: true, confirmLabel: 'Disconnect', message: 'The console forgets the certificate and secret. Microsoft accounts aren\'t changed. Also delete the app in Entra if you don\'t need it any more.' }))) return;
    run('off', async () => { await api.post('/api/settings/m365/disconnect'); setResult(null); await q.reload(); await refresh(); });
  };
  const spin = (what: string, icon: React.ReactElement) => (busy === what ? <Spinner size="extra-tiny" /> : icon);
  const cert = d.next_cert || d.cert;
  const features = result?.features || d.features;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, maxWidth: 860 }}>
      {d.enabled ? <Info intent="success" title="Connected">Microsoft 365 accounts can be managed under Microsoft 365, and created together with AD users.</Info> : (
        <Info title="Optional: only for organizations with Microsoft 365">
          Without it, the console works as before and never contacts Microsoft. Connecting adds a Microsoft 365 page, and the choice to create a Microsoft account when you add a user.{' '}
          The console signs in to Microsoft as an app you register in your tenant: a service account that only has the permissions you give it. AD and Microsoft accounts stay separate, so each keeps its own password.
          People need the role permission “Manage Microsoft 365 accounts” to use it; domain administrators who sign in with their AD account have it.
        </Info>
      )}

      <Card>
        <CardHeader header={<Text weight="semibold">1. Register the app</Text>} description="In the Microsoft Entra admin center (entra.microsoft.com), as an administrator" />
        <Text>App registrations &gt; <b>New registration</b>. Name it “Directory Admin Center”, choose <b>this organizational directory only</b>, and leave the redirect URI empty. Copy the two IDs from its Overview page:</Text>
        <div style={grid}>
          <TextField label="Directory (tenant) ID" required value={v.tenant} onChange={set('tenant')} placeholder="00000000-0000-0000-0000-000000000000" />
          <TextField label="Application (client) ID" required value={v.client_id} onChange={set('client_id')} placeholder="00000000-0000-0000-0000-000000000000" />
          <SelectField label="Cloud" value={v.cloud} onChange={set('cloud')} options={d.clouds.map((c) => ({ value: c.id, label: c.label }))} />
          <TextField label="Default usage location" value={v.usage_location} onChange={(x) => set('usage_location')(x.toUpperCase())} maxLength={2} placeholder="US" hint="Two-letter country code for new accounts. Empty: your organization's country" />
        </div>
      </Card>

      <Card>
        <CardHeader header={<Text weight="semibold">2. Let the console sign in as the app</Text>} />
        <RadioGroup value={v.auth} onChange={(_, x) => set('auth')(x.value)}>
          <Radio value="cert" label="With a certificate (recommended): its private key never leaves this console" />
          <Radio value="secret" label="With a client secret" />
        </RadioGroup>
        {v.auth === 'cert' ? (
          <>
            <Text>Create the certificate, then upload the file in Entra: the app &gt; <b>Certificates &amp; secrets</b> &gt; Certificates &gt; Upload certificate.</Text>
            {cert && <KeyValues items={[['Thumbprint', <code key="t" style={{ wordBreak: 'break-all' }}>{cert.sha1}</code>], ['Valid until', fmtDate(cert.not_after, false)], !!d.next_cert && !!d.cert && ['Status', 'New. The old one stays in use until you press Connect after uploading this one']]} />}
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <Button icon={spin('cert', <CertificateRegular />)} disabled={!!busy} onClick={makeCert}>{cert ? 'Create a new certificate' : 'Create certificate'}</Button>
              {cert && <Button icon={<ArrowDownloadRegular />} disabled={!!busy} onClick={() => run('dl', async () => { const c = await api.get<{ filename: string; pem: string }>('/api/settings/m365/certificate'); download(c.filename, c.pem); })}>Download it again</Button>}
            </div>
          </>
        ) : (
          <>
            <Text>In Entra: the app &gt; <b>Certificates &amp; secrets</b> &gt; New client secret. Copy its <b>Value</b>, not its ID. Microsoft doesn't tell the console when it expires, so note the date.</Text>
            <TextField label="Client secret" type="password" value={v.secret} onChange={set('secret')} autoComplete="new-password" placeholder={d.has_secret ? '•••••••• (saved, leave empty to keep)' : ''} />
          </>
        )}
      </Card>

      <Card>
        <CardHeader header={<Text weight="semibold">3. Give it permissions</Text>} description="Only add the optional ones you want to use" />
        <Text>In Entra: the app &gt; <b>API permissions</b> &gt; Add a permission &gt; Microsoft Graph &gt; <b>Application permissions</b>. Add these, then press <b>Grant admin consent</b>.</Text>
        <DataTable compact rows={features} getKey={(f) => f.label} pageSize={50} columns={[
          { key: 'label', label: 'For', render: (f) => <span>{f.label}{f.note && <Text size={200} block style={{ color: tokens.colorNeutralForeground3 }}>{f.note}</Text>}</span> },
          { key: 'permission', label: 'Permission', render: (f) => <code style={{ fontSize: 12 }}>{f.permission}</code> },
          { key: 'ok', label: '', render: (f) => (f.ok === true ? <Badge appearance="tint" color="success">Granted</Badge> : f.ok === false ? <Badge appearance="tint" color={f.required ? 'danger' : 'informative'}>{f.required ? 'Missing' : 'Not granted'}</Badge> : <Badge appearance="outline">{f.required ? 'Needed' : 'Optional'}</Badge>) },
        ]} />
        <Text size={200}>To reset passwords, also give the app a role: Roles &amp; admins &gt; <b>User Administrator</b> &gt; Add assignments &gt; the app. Microsoft still protects administrator accounts from it.</Text>
      </Card>

      {result?.problem && <Info intent="warning" title="Not connected yet">{result.problem}</Info>}
      {result?.note && <Info>{result.note}</Info>}
      {result?.connected && result.synced && <Info intent="warning" title="This tenant is synced from an on-premises AD">Entra Connect creates the Microsoft accounts of AD users, so “create both” is off. You can still assign licences and manage cloud accounts.</Info>}
      {!!result?.extra.length && <Info intent="warning" title="More permissions than needed">The app also has {result.extra.join(', ')}. Remove what nothing else uses.</Info>}
      <ErrorBar error={error} />
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button appearance="primary" icon={spin('connect', <PlugConnectedRegular />)} disabled={!!busy || !v.tenant || !v.client_id} onClick={connect}>{busy === 'connect' ? 'Contacting Microsoft…' : d.enabled ? 'Check the connection' : 'Connect'}</Button>
        <Button icon={spin('save', <SaveRegular />)} disabled={!!busy} onClick={() => run('save', async () => { await save(); await q.reload(); await refresh(); notify.success('Saved'); })}>Save</Button>
        {(d.enabled || d.has_secret || !!d.cert) && <Button icon={spin('off', <PlugDisconnectedRegular />)} disabled={!!busy} onClick={disconnect}>Disconnect</Button>}
      </div>
    </div>
  );
}
