import React, { useState } from 'react';
import { Badge, Button, Card, CardHeader, Checkbox, Field, Link, Radio, RadioGroup, Spinner, Text, Textarea, makeStyles, tokens } from '@fluentui/react-components';
import { ArrowLeftRegular, PlugConnectedRegular, ServerRegular, ShieldKeyholeRegular, SearchRegular } from '@fluentui/react-icons';
import { useAuth } from '../App.tsx';
import { api, setCsrf } from '../api.ts';
import { ErrorBar, Info, KeyValues, SimpleDialog, TextField, useUi } from '../components/common.tsx';
import { CheckList, FsFix, LiveLog, StepOutput, useJob } from './ReplicationSetup.tsx';
import type { CheckItem, JobResult, ServerPreflight } from './ReplicationSetup.tsx';
import type { CertInfo, Me } from '../types.ts';
import { DockerServer, WhereChoice } from '../components/DockerDc.tsx';
import type { PreparedDc } from '../components/DockerDc.tsx';
import { SetupTotp } from '../components/TwoStep.tsx';
import { fmtDate } from '../util.ts';

const useStyles = makeStyles({
  bg: {
    minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '24px', boxSizing: 'border-box',
    background: `linear-gradient(135deg, ${tokens.colorBrandBackground2} 0%, ${tokens.colorNeutralBackground2} 60%)`,
  },
  card: { width: '460px', maxWidth: '100%', padding: '40px', boxShadow: tokens.shadow28, display: 'flex', flexDirection: 'column', gap: '16px', boxSizing: 'border-box' },
  brand: { display: 'flex', alignItems: 'center', gap: '10px', color: tokens.colorNeutralForeground3 },
  title: { fontSize: '24px', fontWeight: 600, margin: 0, lineHeight: '32px' },
  choices: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '16px' },
  choice: { cursor: 'pointer', padding: '20px', ':hover': { boxShadow: tokens.shadow8 } },
});

function Frame({ wide, children }: { wide?: boolean; children: React.ReactNode }) {
  const s = useStyles();
  const { logout } = useAuth();
  return (
    <div className={s.bg}>
      <Card className={s.card} style={wide ? { width: 900 } : undefined}>
        <div className={s.brand}>
          <img src="/favicon.svg" width={24} height={24} alt="" />
          <Text weight="semibold">Directory Admin Center</Text>
          <div style={{ flex: 1 }} />
          <Link onClick={logout}>Sign out</Link>
        </div>
        {children}
      </Card>
    </div>
  );
}

// ------------------------------------------------------------------ set a new password (first sign-in as Admin)
export function ChangePassword() {
  const s = useStyles();
  const { setMe } = useAuth();
  const [v, setV] = useState({ current: '', new: '', again: '' });
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const set = (k: 'current' | 'new' | 'again') => (x: string) => setV((p) => ({ ...p, [k]: x }));
  const mismatch = v.again && v.new !== v.again;
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      const m = await api.post<Me>('/api/auth/password', { current: v.current, new: v.new });
      setCsrf(m.csrf); setMe(m);
    } catch (err) { setError(err); } finally { setBusy(false); }
  };
  return (
    <Frame>
      <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <h1 className={s.title}>Set your own password</h1>
        <Text>You signed in with the starting password. Replace it before going on; anyone on your network could guess it.</Text>
        <TextField label="Current password" type="password" value={v.current} onChange={set('current')} autoComplete="current-password" autoFocus />
        <TextField label="New password" type="password" value={v.new} onChange={set('new')} autoComplete="new-password" hint="At least 10 characters, and not containing the username" />
        <Field label="New password again" validationState={mismatch ? 'error' : undefined} validationMessage={mismatch ? 'The passwords differ' : undefined}>
          <TextField type="password" value={v.again} onChange={set('again')} autoComplete="new-password" />
        </Field>
        <ErrorBar error={error} title="Couldn't change it" />
        <div><Button appearance="primary" type="submit" disabled={busy || !v.current || v.new.length < 10 || v.new !== v.again}>{busy ? 'Saving…' : 'Set password'}</Button></div>
      </form>
    </Frame>
  );
}

// ------------------------------------------------------------------ two-step sign-in is required, and not set up yet
export function RequireTotp() {
  const s = useStyles();
  return (
    <Frame>
      <h1 className={s.title}>Set up two-step sign-in</h1>
      <Text>This console asks everyone for a code from an authenticator app as well as their password. You only set this up once.</Text>
      <SetupTotp forced onDone={() => { /* the new session state takes over */ }} />
    </Frame>
  );
}

// ------------------------------------------------------------------ connect a DC that already runs (changes nothing on it)
/** /api/setup/probe: what an anonymous look at a DC found. */
interface Probe {
  name: string;
  domain: string;
  dns_host: string;
  type: string;
  latency_ms: number;
  cert?: CertInfo;
  known?: string;
}

/** A DC just added to the console (/api/setup/connect, or the new-domain job's result). */
export type Connected = JobResult;

interface Reach {
  host: string;
  port: number | string;
  use_ssl: boolean;
  start_tls: boolean;
}

export function ConnectDc({ onConnected, initialHost = '' }: { onConnected: (dc: Connected) => void; initialHost?: string }) {
  const [v, setV] = useState<Reach>({ host: initialHost, port: 636, use_ssl: true, start_tls: false });
  const [adv, setAdv] = useState(false);
  const [found, setFound] = useState<Probe | null>(null);
  const [extra, setExtra] = useState({ name: '', type: 'samba', username: '', password: '' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const set = <K extends keyof Reach>(k: K, x: Reach[K]) => { setV((p) => ({ ...p, [k]: x })); setFound(null); };
  const find = async () => {
    setBusy(true); setError(null); setFound(null);
    try {
      const r = await api.post<Probe>('/api/setup/probe', { ...v, port: Number(v.port) || 636 });
      setFound(r); setExtra((e) => ({ ...e, name: r.name, type: r.type }));
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  const connect = async () => {
    setBusy(true); setError(null);
    try { onConnected(await api.post<Connected>('/api/setup/connect', { ...v, port: Number(v.port) || 636, ...extra })); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <Info intent="success" title="Nothing on the domain controller changes">
        The console only stores how to reach it. It doesn't install Samba, change files or restart anything.
      </Info>
      <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <div style={{ flex: '1 1 260px' }}>
          <TextField label="Domain controller (name or IP address)" required value={v.host} onChange={(x) => set('host', x)} placeholder="dc1.example.com"
            onKeyDown={(e) => { if (e.key === 'Enter' && v.host) find(); }} />
        </div>
        <Button appearance={found ? 'secondary' : 'primary'} icon={busy && !found ? <Spinner size="extra-tiny" /> : <SearchRegular />} disabled={busy || !v.host} onClick={find}>Find it</Button>
      </div>
      <Link onClick={() => setAdv(!adv)}>{adv ? 'Hide connection options' : 'Connection options'}</Link>
      {adv && (
        <div style={{ display: 'flex', gap: 16, alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <RadioGroup layout="horizontal" value={v.use_ssl ? 'ldaps' : 'starttls'}
            onChange={(_, d) => { const ssl = d.value === 'ldaps'; setV((p) => ({ ...p, use_ssl: ssl, start_tls: !ssl, port: ssl ? 636 : 389 })); setFound(null); }}>
            <Radio value="ldaps" label="LDAPS" />
            <Radio value="starttls" label="StartTLS" />
          </RadioGroup>
          <div style={{ width: 110 }}><TextField label="Port" type="number" value={v.port} onChange={(x) => set('port', x)} /></div>
        </div>
      )}
      <ErrorBar error={error} title="That didn't work" />
      {found && (
        <>
          <Card>
            <CardHeader header={<Text weight="semibold">Found {found.name} in {found.domain}</Text>} description={`Answered in ${found.latency_ms} ms`} />
            <KeyValues items={[
              ['Domain', found.domain], ['Its own name', found.dns_host],
              found.cert ? ['LDAPS certificate', `${found.cert.common_name || found.cert.subject}, until ${fmtDate(found.cert.not_after, false)}${found.cert.expired ? ' (expired)' : ''}`] : null,
              found.cert ? ['Fingerprint (SHA-256)', <code key="f" style={{ fontSize: 11, wordBreak: 'break-all' }}>{found.cert.sha256}</code>] : null,
            ]} />
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12, alignItems: 'start' }}>
              <TextField label="Name in the console" value={extra.name} onChange={(x) => setExtra({ ...extra, name: x })} />
              <Field label="Platform">
                <RadioGroup layout="horizontal" value={extra.type} onChange={(_, d) => setExtra({ ...extra, type: d.value })}>
                  <Radio value="samba" label="Samba" />
                  <Radio value="windows" label="Windows" />
                </RadioGroup>
              </Field>
              <TextField label="Check my sign-in (optional)" value={extra.username} onChange={(x) => setExtra({ ...extra, username: x })} placeholder={`you@${found.domain}`} autoComplete="off" />
              {extra.username && <TextField label="Password" type="password" value={extra.password} onChange={(x) => setExtra({ ...extra, password: x })} hint="Used once to check, not stored" autoComplete="off" />}
            </div>
          </Card>
          {found.known ? <Info intent="warning">This DC is already in the console as {found.known}.</Info> : (
            <div><Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <PlugConnectedRegular />} disabled={busy} onClick={connect}>Connect</Button></div>
          )}
        </>
      )}
    </div>
  );
}

export function ConnectDcDialog({ onClose, onConnected, initialHost }: { onClose: () => void; onConnected: (dc: Connected) => void; initialHost?: string }) {
  return (
    <SimpleDialog open wide title="Connect an existing domain controller" onClose={onClose}>
      <ConnectDc initialHost={initialHost} onConnected={onConnected} />
    </SimpleDialog>
  );
}

// ------------------------------------------------------------------ create a brand-new domain
interface NewDomainForm {
  host: string; port: number | string; username: string; auth: string; password: string; private_key: string; passphrase: string;
  sudo: boolean; realm: string; netbios: string; admin_password: string; dns_forwarder: string; install_packages: boolean;
}

const ND_EMPTY: NewDomainForm = {
  host: '', port: 22, username: 'root', auth: 'password', password: '', private_key: '', passphrase: '', sudo: false,
  realm: '', netbios: '', admin_password: '', dns_forwarder: '', install_packages: true,
};

function NewDomain({ onDone, onConnectInstead }: { onDone: (r: JobResult) => void; onConnectInstead: (host: string) => void }) {
  const [v, setV] = useState(ND_EMPTY);
  const [again, setAgain] = useState('');
  const [docker, setDocker] = useState(false);
  const [box, setBox] = useState<PreparedDc | null>(null);
  const [pre, setPre] = useState<ServerPreflight | null>(null);
  const [keyOk, setKeyOk] = useState(false);
  const [busy, setBusy] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [log, setLog] = useState<CheckItem | null>(null);
  const [error, setError] = useState<unknown>(null);
  const { confirm } = useUi();
  const { job, log: live } = useJob(jobId, '/api/setup/jobs');
  const set = <K extends keyof NewDomainForm>(k: K) => (x: NewDomainForm[K]) => { setV((p) => ({ ...p, [k]: x })); setPre(null); setKeyOk(false); };
  const body = () => ({ ...v, port: Number(v.port) || 22, ...(docker ? { host: box?.host || '', prepared: box?.prepared || '' } : {}) });
  const check = async () => {
    setBusy(true); setPre(null); setKeyOk(false); setError(null);
    try { const r = await api.post<ServerPreflight>('/api/setup/new-domain/preflight', body()); setPre(r); setKeyOk(!!r.known_key); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  const start = async () => {
    if (!pre) return;
    const f = pre.facts;
    if (!(await confirm({ title: `Create the domain ${f.domain}`, confirmLabel: 'Create the domain',
      message: `${docker ? box?.container : v.host} becomes ${f.name}, the first domain controller of ${f.domain} (${f.netbios}).\n\nIts file-sharing services are replaced by Samba's AD service. Existing configuration files are backed up first. The domain's name can't be changed later.` }))) return;
    setError(null);
    try { setJobId((await api.post<{ job: string }>('/api/setup/new-domain/start', { ...body(), host_key: pre.host_key })).job); } catch (e) { setError(e); }
  };
  if (jobId) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {job?.state === 'failed' && <Info intent="error" title="The setup stopped">{job.error}</Info>}
        {job && <CheckList items={job.steps} onLog={setLog} />}
        <LiveLog log={live} running={!job || job.state === 'running'} height={320} />
        {job?.state === 'done' && <div><Button appearance="primary" onClick={() => job.result && onDone(job.result)}>Continue</Button></div>}
        {job?.state === 'failed' && <div><Button onClick={() => { setJobId(null); setPre(null); }}>Back to the form</Button></div>}
        {log && <StepOutput jobId={jobId} step={log} base="/api/setup/jobs" onClose={() => setLog(null)} />}
      </div>
    );
  }
  const grid: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12, alignItems: 'start' };
  const ready = v.realm && v.admin_password && v.admin_password === again && (docker ? box : v.host && (v.auth === 'password' ? v.password : v.private_key));
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <Info>
        For a fresh Debian or Ubuntu server, or a Docker container on a Linux host. The console installs Samba and makes it the first domain controller of a new domain.
        A server that is already a domain controller is refused, never overwritten.
      </Info>
      <Text weight="semibold">The new domain</Text>
      <div style={grid}>
        <TextField label="Domain name" required value={v.realm} onChange={set('realm')} placeholder="ad.example.com" hint="Can't be changed later" />
        <TextField label="Short name (NetBIOS)" value={v.netbios} onChange={set('netbios')} placeholder={(v.realm.split('.')[0] || 'EXAMPLE').toUpperCase()} />
        <TextField label="DNS forwarder (optional)" value={v.dns_forwarder} onChange={set('dns_forwarder')} placeholder="The server's current DNS" hint="IP address for internet names" />
        <TextField label="Administrator password" required type="password" value={v.admin_password} onChange={set('admin_password')} autoComplete="new-password" hint="At least 12 characters. You'll sign in with it" />
        <TextField label="Administrator password again" required type="password" value={again} onChange={setAgain} autoComplete="new-password" hint={again && again !== v.admin_password ? 'The passwords differ' : undefined} />
      </div>
      <Text weight="semibold">The server</Text>
      <WhereChoice docker={docker} onChange={(d) => { setDocker(d); setPre(null); setKeyOk(false); }} />
      {docker && <DockerServer value={box} onReady={(p) => { setBox(p); setPre(null); setKeyOk(false); }} />}
      {!docker && <><div style={grid}>
        <TextField label="Name or IP address" required value={v.host} onChange={set('host')} placeholder="10.0.0.10" />
        <TextField label="SSH port" value={v.port} onChange={set('port')} />
        <TextField label="SSH user" value={v.username} onChange={set('username')} />
      </div>
      <RadioGroup layout="horizontal" value={v.auth} onChange={(_, d) => set('auth')(d.value)}>
        <Radio value="password" label="Password" />
        <Radio value="key" label="Private key" />
      </RadioGroup>
      {v.auth === 'password' ? <div style={{ maxWidth: 360 }}><TextField label="SSH password" type="password" value={v.password} onChange={set('password')} autoComplete="new-password" /></div> : (
        <div style={grid}>
          <Field label="Private key (OpenSSH format)"><Textarea rows={4} value={v.private_key} onChange={(e) => set('private_key')(e.target.value)} style={{ fontFamily: 'monospace' }} /></Field>
          <TextField label="Key passphrase (if any)" type="password" value={v.passphrase} onChange={set('passphrase')} />
        </div>
      )}
      <Checkbox label="Run commands with sudo (the user isn't root)" checked={v.sudo} onChange={(_, d) => set('sudo')(!!d.checked)} /></>}
      <ErrorBar error={error} />
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button appearance={pre?.ok ? 'secondary' : 'primary'} icon={busy ? <Spinner size="extra-tiny" /> : <ShieldKeyholeRegular />} disabled={!ready || busy} onClick={check}>{busy ? 'Checking…' : pre ? 'Check again' : docker ? 'Check the container' : 'Check the server'}</Button>
        {pre?.ok && <Button appearance="primary" icon={<ServerRegular />} disabled={!keyOk} onClick={start}>Create the domain</Button>}
      </div>
      {pre && (
        <Card>
          <CardHeader header={<Text weight="semibold">{pre.ok ? 'Checks passed' : 'Fix these first'}</Text>} description="Nothing has been changed on the server yet." />
          <CheckList items={pre.checks} />
          {pre.facts.existing_dc && <div><Button appearance="primary" icon={<PlugConnectedRegular />} onClick={() => onConnectInstead(v.host)}>Connect to it instead</Button></div>}
          {pre.facts.fs?.fix && <FsFix fs={pre.facts.fs} />}
          {pre.ok && !pre.known_key && (
            <>
              <Text>SSH host key: <code>{pre.fingerprint}</code></Text>
              <Checkbox checked={keyOk} onChange={(_, d) => setKeyOk(!!d.checked)} label="This is the server's key (compare with 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' on the server)" />
            </>
          )}
        </Card>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ the first-run page
export default function FirstRun() {
  const s = useStyles();
  const { refresh, logout } = useAuth();
  const [mode, setMode] = useState<'connect' | 'new' | null>(null);
  const [host, setHost] = useState('');
  const [done, setDone] = useState<JobResult | null>(null);
  if (done) {
    return (
      <Frame>
        <h1 className={s.title}>You're connected</h1>
        <Info intent="success" title={`${done.name} · ${done.domain}`}>The console can reach your domain.</Info>
        <Text>
          Sign in with a domain administrator account now{done.username ? <> (<code>{done.username}</code> and the password you just set)</> : null}.
          Everything you do is then done, and logged, as you. Keep the local Admin account for when the domain can't be reached.
        </Text>
        {done.ip && <Info title="Next: DNS">Point your computers' DNS at {done.ip}, so they can find the domain and join it.</Info>}
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Button appearance="primary" onClick={logout}>Sign in to the domain</Button>
          <Button onClick={refresh}>Stay signed in as Admin</Button>
        </div>
      </Frame>
    );
  }
  return (
    <Frame wide>
      <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
        {mode && <Button appearance="subtle" icon={<ArrowLeftRegular />} onClick={() => setMode(null)} aria-label="Back" />}
        <h1 className={s.title}>{mode === 'connect' ? 'Connect a domain controller' : mode === 'new' ? 'Create a new domain' : 'Welcome. Do you already have a domain?'}</h1>
      </div>
      {!mode && (
        <div className={s.choices}>
          <Card className={s.choice} onClick={() => setMode('connect')}>
            <CardHeader image={<PlugConnectedRegular fontSize={28} />} header={<Text weight="semibold" size={400}>Yes, connect to it</Text>} />
            <Text>You have a running domain controller, Samba or Windows. Nothing is installed or changed on it.</Text>
            <div><Badge appearance="tint" color="success">Changes nothing</Badge></div>
          </Card>
          <Card className={s.choice} onClick={() => setMode('new')}>
            <CardHeader image={<ServerRegular fontSize={28} />} header={<Text weight="semibold" size={400}>No, create one</Text>} />
            <Text>You have a fresh Debian or Ubuntu server, or a Linux host with Docker. The console sets up Samba and a new domain on it over SSH.</Text>
            <div><Badge appearance="tint" color="informative">Needs SSH</Badge></div>
          </Card>
        </div>
      )}
      {mode === 'connect' && <ConnectDc initialHost={host} onConnected={setDone} />}
      {mode === 'new' && <NewDomain onDone={setDone} onConnectInstead={(h) => { setHost(h); setMode('connect'); }} />}
    </Frame>
  );
}
