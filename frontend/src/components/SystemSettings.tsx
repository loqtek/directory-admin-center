import React, { useEffect, useState } from 'react';
import { Badge, Button, Card, CardHeader, Checkbox, Radio, RadioGroup, Spinner, Text, tokens } from '@fluentui/react-components';
import { ArrowResetRegular, PlugConnectedRegular, SaveRegular } from '@fluentui/react-icons';
import { useNavigate } from 'react-router-dom';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, KeyValues, Loading, SimpleDialog, TextField, useAsync, useUi } from './common.tsx';

const grid: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12, alignItems: 'start' };

// ================================================================== DNS
interface DnsResult { server: string; label: string; name: string; ok: boolean; answered: boolean; addresses: string[]; ms: number | null; error: string }

/** /api/settings/dns */
interface DnsView {
  servers: string[];
  search: string;
  fallback: boolean;
  can_change: boolean;
  current: string[];
  docker: string[];
  domains: string[];
}

export function DnsSettings() {
  const q = useAsync(() => api.get<DnsView>('/api/settings/dns'), []);
  const [own, setOwn] = useState(false);
  const [servers, setServers] = useState(['', '', '']);
  const [search, setSearch] = useState('');
  const [fallback, setFallback] = useState(true);
  const [results, setResults] = useState<DnsResult[] | null>(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState<unknown>(null);
  const { notify, confirm } = useUi();
  const d = q.data;
  useEffect(() => { if (d) { setOwn(d.servers.length > 0); setServers([0, 1, 2].map((i) => d.servers[i] || '')); setSearch(d.search); setFallback(d.fallback); } }, [d]);
  if (q.error) return <ErrorBar error={q.error} />;
  if (!d) return <Loading />;
  const body = (force = false) => ({ servers: own ? servers.filter((x) => x.trim()) : [], search: own ? search : '', fallback, force });
  const test = async () => {
    setBusy('test'); setError(null); setResults(null);
    try { setResults((await api.post<{ results: DnsResult[] }>('/api/settings/dns/test', body())).results); } catch (e) { setError(e); } finally { setBusy(''); }
  };
  const put = async (force: boolean) => { q.setData(await api.put<DnsView>('/api/settings/dns', body(force))); notify.success('DNS settings saved', 'The whole container uses them from now on'); };
  const save = async () => {
    setBusy('save'); setError(null);
    try { await put(false); } catch (e) {
      const err = e as { status?: number; message: string };
      if (err.status === 409 && d.can_change) {
        if (await confirm({ title: 'This may cut the console off', danger: true, confirmLabel: 'Save anyway', message: `${err.message}\n\nThe console may no longer find your domain controllers.` })) { try { await put(true); } catch (x) { setError(x); } }
      } else setError(e);
    } finally { setBusy(''); }
  };
  const empty = own && !servers.some((x) => x.trim());
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, maxWidth: 860 }}>
      <Info>These are the DNS servers of the container this software runs in. It uses them for every lookup: your domain controllers, mail server, single sign-on and everything else. Your domain controllers' own DNS settings aren't changed.</Info>
      {!d.can_change && <Info intent="warning" title="This container can't change its DNS">Recreate it with the current image (docker compose up -d --build), or set “dns:” for it in docker-compose.yml.</Info>}
      <Card>
        <CardHeader header={<Text weight="semibold">DNS servers</Text>} />
        <KeyValues items={[['In use now', d.current.join(', ') || 'None'], ['From Docker', d.docker.join(', ') || 'Unknown']]} />
        <RadioGroup value={own ? 'own' : 'docker'} onChange={(_, x) => { setOwn(x.value === 'own'); setResults(null); }}>
          <Radio value="docker" label="Use what Docker provides" />
          <Radio value="own" label="Use these DNS servers" />
        </RadioGroup>
        {own && (
          <>
            <div style={grid}>
              {servers.map((s, i) => <TextField key={i} label={['First server', 'Second (optional)', 'Third (optional)'][i]} value={s} placeholder={i === 0 ? '10.0.0.10' : ''} onChange={(x) => { setServers(servers.map((y, j) => (j === i ? x : y))); setResults(null); }} />)}
              <TextField label="Search domain (optional)" value={search} onChange={(x) => { setSearch(x); setResults(null); }} placeholder={d.domains[0] || 'ad.example.com'} hint="Added to short names like dc1" />
            </div>
            <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Usually the IP addresses of your domain controllers, because they know every name in AD.</Text>
            <Checkbox label="Ask Docker's DNS if none of these answers" checked={fallback} onChange={(_, x) => setFallback(!!x.checked)} />
          </>
        )}
        {results && (
          <DataTable compact rows={results} getKey={(r) => `${r.server} ${r.name}`} pageSize={100} columns={[
            { key: 'server', label: 'DNS server' },
            { key: 'name', label: 'Asked for', render: (r) => <span>{r.name}{r.label && <Text size={200} block style={{ color: tokens.colorNeutralForeground3 }}>{r.label}</Text>}</span> },
            { key: 'ok', label: 'Result', render: (r) => <span><Badge appearance="tint" color={r.ok ? 'success' : r.answered ? 'warning' : 'danger'}>{r.ok ? 'Found' : r.answered ? 'Not found' : 'No answer'}</Badge> {r.ok ? `${r.addresses.join(', ')} (${r.ms} ms)` : r.error}</span> },
          ]} />
        )}
        <ErrorBar error={error} />
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Button appearance="primary" icon={busy === 'save' ? <Spinner size="extra-tiny" /> : <SaveRegular />} disabled={!!busy || empty || !d.can_change} onClick={save}>Save</Button>
          <Button icon={busy === 'test' ? <Spinner size="extra-tiny" /> : <PlugConnectedRegular />} disabled={!!busy || empty} onClick={test}>{busy === 'test' ? 'Asking…' : 'Test'}</Button>
        </div>
      </Card>
    </div>
  );
}

// ================================================================== clear data and factory reset
/** /api/settings/data */
interface DataView {
  items: { id: string; count: number; size: number | null }[];
  ca_keys: string[];
  env: string[];
  total: number;
  busy: string;
  can_factory: boolean;
  needs_password: boolean;
}

const KINDS: Record<string, [string, string]> = {
  audit: ['Audit log', 'Who did what in this console'],
  notifications: ['Notifications', 'What the bell shows, for everyone'],
  snapshots: ['Configuration snapshots', 'Can\'t be restored from afterwards'],
  backups: ['DC backups', 'The copies stored here, not the DCs themselves'],
  macros: ['Macros', 'The standard ones come back. GPOs and users they made stay in AD'],
  certificates: ['Certificates and CAs', 'Including CA private keys. Certificates already installed keep working, but can\'t be renewed or revoked here'],
};
const size = (b: number) => (b > 1e9 ? `${(b / 1e9).toFixed(1)} GB` : b > 1e6 ? `${(b / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(b / 1e3))} KB`);

function FactoryDialog({ d, onClose }: { d: DataView; onClose: () => void }) {
  const [text, setText] = useState('');
  const [pw, setPw] = useState('');
  const [state, setState] = useState<'ask' | 'busy' | 'done'>('ask');
  const [error, setError] = useState<unknown>(null);
  const ready = text === 'RESET' && (!d.needs_password || !!pw);
  const run = async () => {
    setState('busy'); setError(null);
    try { await api.post('/api/settings/data/factory-reset', { confirm: text, password: pw }); } catch (e) { setError(e); setState('ask'); return; }
    // it starts over with a new certificate: wait until it answers, or (if the browser doesn't accept that yet) give up waiting
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      try { const r = await fetch('/api/public/info', { cache: 'no-store' }); if (r.ok && (await r.json()).first_login) { window.location.href = '/'; return; } } catch { /* not back yet */ }
    }
    setState('done');
  };
  return (
    <SimpleDialog open title={state === 'ask' ? 'Factory reset' : 'Starting over'} onClose={() => { if (state === 'ask') onClose(); }}
      actions={state === 'ask' ? <><Button appearance="primary" style={ready ? { background: tokens.colorPaletteRedBackground3 } : undefined} disabled={!ready} onClick={run}>Erase and start over</Button><Button onClick={onClose}>Cancel</Button></>
        : <Button appearance="primary" disabled={state === 'busy'} onClick={() => { window.location.href = '/'; }}>Open the sign-in page</Button>}>
      {state === 'ask' ? (
        <>
          <Info intent="warning" title="This can't be undone">Everything stored in this software is erased. Your Active Directory and your domain controllers are not touched.</Info>
          {d.needs_password && <TextField label="Your password" type="password" value={pw} onChange={setPw} autoComplete="current-password" />}
          <TextField label="Type RESET to confirm" value={text} onChange={setText} autoComplete="off" />
          <ErrorBar error={error} />
        </>
      ) : state === 'busy' ? <Spinner label="Erasing and restarting. This takes about 20 seconds." /> : (
        <Text>The console has started over with a new certificate, so your browser may show a warning first. {d.env.includes('AD_DCS') ? 'Sign in with your AD account: the DCs from your Docker settings are back.' : 'Sign in as admin with the password admin, and choose a new one right away.'}</Text>
      )}
    </SimpleDialog>
  );
}

export function ResetSettings() {
  const q = useAsync(() => api.get<DataView>('/api/settings/data'), []);
  const [factory, setFactory] = useState(false);
  const { notify, confirm } = useUi();
  const nav = useNavigate();
  const d = q.data;
  if (q.error) return <ErrorBar error={q.error} />;
  if (!d) return <Loading />;
  const clear = async (id: string) => {
    const [name, hint] = KINDS[id];
    if (!(await confirm({ title: `Clear: ${name}`, danger: true, confirmLabel: 'Clear', message: `${hint}.\n\nThis only clears data stored in this software. Your AD and domain controllers are not touched. It can't be undone.` }))) return;
    try { await api.post('/api/settings/data/clear', { what: id }); notify.success(`${name} cleared`); q.reload(); } catch (e) { notify.error(e); }
  };
  const backups = d.items.find((x) => x.id === 'backups')?.count || 0;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, maxWidth: 860 }}>
      <Info title="This only resets this software">Nothing on this page changes your Active Directory or your domain controllers. Users, groups, policies and the DCs themselves stay exactly as they are.</Info>
      {!!d.busy && <Info intent="warning">{d.busy}</Info>}
      {!d.can_factory && <Info intent="warning">Only full administrators can clear data or do a factory reset.</Info>}
      <Card>
        <CardHeader header={<Text weight="semibold">Clear stored data</Text>} description={`This software uses ${size(d.total)} in total`} />
        <DataTable compact rows={d.items} getKey={(r) => r.id} columns={[
          { key: 'id', label: 'Data', render: (r) => <span>{KINDS[r.id][0]}<Text size={200} block style={{ color: tokens.colorNeutralForeground3 }}>{KINDS[r.id][1]}</Text></span> },
          { key: 'count', label: 'Stored', render: (r) => `${r.count}${r.size ? ` · ${size(r.size)}` : ''}` },
          { key: 'x', label: '', render: (r) => <Button size="small" disabled={!r.count || !!d.busy || !d.can_factory} onClick={() => clear(r.id)}>Clear</Button> },
        ]} />
      </Card>
      <Card>
        <CardHeader header={<Text weight="semibold">Factory reset</Text>} description="Back to how this software was when it was first installed" />
        <Text>Erases all settings, DC entries, passwords, local users, roles, macros, certificates, snapshots, backups and logs stored here. Then you sign in as <b>admin</b> with the password <b>admin</b> and set it up again.</Text>
        {d.ca_keys.length > 0 && (
          <Info intent="warning" title="Save your CA keys first">
            The private key of {d.ca_keys.join(', ')} is stored here. Without a copy you can never issue or revoke certificates from {d.ca_keys.length === 1 ? 'it' : 'them'} again. <Button size="small" onClick={() => nav('/certificates/authorities')}>Go to Authorities</Button>
          </Info>
        )}
        {backups > 0 && <Info intent="warning" title={`${backups} DC backup${backups === 1 ? '' : 's'} will be erased`}>They can only be opened by this installation, so download the ones you want to keep. <Button size="small" onClick={() => nav('/backup/dc')}>Go to DC backups</Button></Info>}
        {d.env.length > 0 && <Info intent="warning" title="Your Docker settings come back">{d.env.join(' and ')} {d.env.length === 1 ? 'is' : 'are'} set for this container, so {d.env.includes('AD_DCS') ? 'those DCs' : 'that administrator'} will be there again after the reset instead of admin / admin. Remove {d.env.length === 1 ? 'it' : 'them'} from your .env file and recreate the container first if you want a truly empty start.</Info>}
        <Info>Until you change the password, anyone who can open this page can sign in as admin. Only reset when you can finish the setup right away.</Info>
        <div><Button icon={<ArrowResetRegular />} disabled={!!d.busy || !d.can_factory} onClick={() => setFactory(true)}>Factory reset…</Button></div>
      </Card>
      {factory && <FactoryDialog d={d} onClose={() => setFactory(false)} />}
    </div>
  );
}
