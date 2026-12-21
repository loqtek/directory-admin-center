import React, { useState } from 'react';
import { Button, Card, CardHeader, Checkbox, Field, Radio, RadioGroup, Spinner, Text, Textarea, tokens } from '@fluentui/react-components';
import { ArrowDownloadRegular, BoxRegular, CopyRegular, ShieldKeyholeRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { ErrorBar, Info, Mono, TextField, useAsync, useUi } from './common.tsx';
import { CheckList, LiveLog, StepOutput, useJob } from '../pages/ReplicationSetup.tsx';
import type { CheckItem } from '../pages/ReplicationSetup.tsx';
import { copyText, download } from '../util.ts';

/** A container that waits to become a DC. The server keeps its SSH key. */
export interface PreparedDc { prepared: string; name: string; host: string; container: string; port?: number; docker_host?: string }

interface HostCheck { ok: boolean; checks: CheckItem[]; facts: { ip?: string; name?: string; ips?: string[] }; host_key: string; fingerprint: string }

const grid: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12, alignItems: 'start' };
const EMPTY = { host: '', port: '22', username: 'root', auth: 'password', password: '', private_key: '', passphrase: '', name: '', ip: '', ssh_port: '2222', dns_forwarder: '' };
const rmCommand = (c: string) => `docker rm -f ${c}; docker volume rm $(docker volume ls -q --filter name=^${c}_)`;

/** Where the new DC runs: on a server, or in a container. */
export function WhereChoice({ docker, onChange }: { docker: boolean; onChange: (docker: boolean) => void }) {
  return (
    <Field label="Where does it run?">
      <RadioGroup value={docker ? 'docker' : 'server'} onChange={(_, d) => onChange(d.value === 'docker')}>
        <Radio value="server" label="Directly on a Linux server" />
        <Radio value="docker" label="In a Docker container on a Linux host" />
      </RadioGroup>
    </Field>
  );
}

/** Prepares a container over SSH to its Docker host, or with a compose file. Calls onReady once there is something to check. */
export function DockerServer({ value, onReady }: { value: PreparedDc | null; onReady: (p: PreparedDc | null) => void }) {
  const waiting = useAsync(() => api.get<{ items: PreparedDc[] }>('/api/replication/docker-dc/prepared'), []);
  const [how, setHow] = useState<'ssh' | 'compose'>('ssh');
  const [v, setV] = useState(EMPTY);
  const [pre, setPre] = useState<HostCheck | null>(null);
  const [keyOk, setKeyOk] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [jobId, setJobId] = useState<string | null>(null);
  const [log, setLog] = useState<CheckItem | null>(null);
  const [file, setFile] = useState<(PreparedDc & { compose: string }) | null>(null);
  const { job, log: live } = useJob(jobId, '/api/replication/docker-dc/jobs');
  const { notify } = useUi();
  const set = (k: keyof typeof EMPTY) => (x: string) => { setV((p) => ({ ...p, [k]: x })); setPre(null); setKeyOk(false); setFile(null); };
  const run = async (fn: () => Promise<void>) => { setBusy(true); setError(null); try { await fn(); } catch (e) { setError(e); } finally { setBusy(false); } };
  const body = () => ({ ...v, port: Number(v.port) || 22, ssh_port: Number(v.ssh_port) || 2222 });
  const check = () => run(async () => { setPre(null); setKeyOk(false); setPre(await api.post<HostCheck>('/api/replication/docker-dc/check', body())); });
  const create = () => run(async () => { setJobId((await api.post<{ job: string }>('/api/replication/docker-dc/create', { ...body(), host_key: pre!.host_key })).job); });
  const compose = () => run(async () => { setFile(await api.post('/api/replication/docker-dc/compose', { name: v.name, ip: v.ip, ssh_port: Number(v.ssh_port) || 2222, dns_forwarder: v.dns_forwarder })); });
  const forget = async (p: PreparedDc) => { try { await api.del(`/api/replication/docker-dc/prepared/${p.prepared}`); waiting.reload(); if (value?.prepared === p.prepared) onReady(null); } catch (e) { notify.error(e); } };
  const result = job?.result as unknown as PreparedDc | undefined;

  if (value) {
    return (
      <Info intent="success" title={`Using the container ${value.container}`}>
        On {value.host}. Its name in AD will be {value.name}. <Button size="small" onClick={() => { onReady(null); setJobId(null); setPre(null); waiting.reload(); }}>Choose another</Button>
      </Info>
    );
  }
  if (jobId) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {job?.state === 'failed' && <Info intent="error" title="The container couldn't be prepared">{job.error}</Info>}
        {job && <CheckList items={job.steps} onLog={setLog} />}
        <LiveLog log={live} running={!job || job.state === 'running'} height={260} />
        {job?.state === 'done' && result && <div><Button appearance="primary" onClick={() => onReady(result)}>Continue with {result.name}</Button></div>}
        {job?.state === 'failed' && <div><Button onClick={() => { setJobId(null); setPre(null); }}>Back</Button></div>}
        {log && <StepOutput jobId={jobId} step={log} base="/api/replication/docker-dc/jobs" onClose={() => setLog(null)} />}
      </div>
    );
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      {(waiting.data?.items || []).map((p) => (
        <Info key={p.prepared} title={`${p.container} is waiting`}>
          On {p.host}, not a domain controller yet. <Button size="small" onClick={() => onReady(p)}>Use it</Button> <Button size="small" appearance="subtle" onClick={() => forget(p)}>Forget it</Button>
        </Info>
      ))}
      <Info>
        For a Linux host with Docker Engine whose IP address never changes. The container uses the host's network, because computers have to reach a DC on its real address, so no other DNS, file or directory server can run on that address. Docker Desktop on Windows or Mac doesn't work for this.
      </Info>
      <div style={grid}>
        <TextField label="Name of the new DC" required value={v.name} onChange={set('name')} placeholder="dc3" hint="Not the host's own name" />
        <TextField label={how === 'compose' ? 'IP address of the host' : 'IP address (optional)'} required={how === 'compose'} value={v.ip} onChange={set('ip')} placeholder={how === 'compose' ? '10.0.0.10' : 'The one you connect to'} hint="If the host has several: the one for the DC" />
        <TextField label="SSH port of the container" value={v.ssh_port} onChange={set('ssh_port')} hint="22 stays the host's" />
        <TextField label="DNS forwarder (optional)" value={v.dns_forwarder} onChange={set('dns_forwarder')} placeholder="The host's DNS server" hint="IP address for internet names" />
      </div>
      <RadioGroup value={how} onChange={(_, d) => { setHow(d.value as 'ssh' | 'compose'); setError(null); setFile(null); }}>
        <Radio value="ssh" label="Let the console start it, over SSH to the Docker host" />
        <Radio value="compose" label="Give me a compose file, and I start it" />
      </RadioGroup>
      {how === 'ssh' ? (
        <>
          <div style={grid}>
            <TextField label="Docker host (name or IP address)" required value={v.host} onChange={set('host')} placeholder="10.0.0.10" />
            <TextField label="SSH port" value={v.port} onChange={set('port')} />
            <TextField label="SSH user" value={v.username} onChange={set('username')} hint="root, or someone who may use Docker" />
          </div>
          <RadioGroup layout="horizontal" value={v.auth} onChange={(_, d) => set('auth')(d.value)}><Radio value="password" label="Password" /><Radio value="key" label="Private key" /></RadioGroup>
          {v.auth === 'password' ? <div style={{ maxWidth: 360 }}><TextField label="SSH password" type="password" value={v.password} onChange={set('password')} autoComplete="new-password" hint="Used for this setup, not stored" /></div> : (
            <div style={grid}>
              <Field label="Private key (OpenSSH format)"><Textarea rows={4} value={v.private_key} onChange={(e) => set('private_key')(e.target.value)} style={{ fontFamily: 'monospace' }} /></Field>
              <TextField label="Key passphrase (if any)" type="password" value={v.passphrase} onChange={set('passphrase')} />
            </div>
          )}
          <ErrorBar error={error} />
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <Button appearance={pre?.ok ? 'secondary' : 'primary'} icon={busy ? <Spinner size="extra-tiny" /> : <ShieldKeyholeRegular />} disabled={busy || !v.host || !v.name} onClick={check}>{pre ? 'Check again' : 'Check the Docker host'}</Button>
            {pre?.ok && <Button appearance="primary" icon={<BoxRegular />} disabled={busy || !keyOk} onClick={create}>Start the container</Button>}
          </div>
          {pre && (
            <Card>
              <CardHeader header={<Text weight="semibold">{pre.ok ? 'Checks passed' : 'Fix these first'}</Text>} description="Nothing has been changed on the host yet." />
              <CheckList items={pre.checks} />
              {pre.ok && (
                <>
                  <Text>SSH host key of {v.host}: <code style={{ overflowWrap: 'anywhere' }}>{pre.fingerprint}</code></Text>
                  <Checkbox checked={keyOk} onChange={(_, d) => setKeyOk(!!d.checked)} label="This is the Docker host's key (compare with 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' on it)" />
                </>
              )}
            </Card>
          )}
        </>
      ) : (
        <>
          <ErrorBar error={error} />
          <div><Button appearance={file ? 'secondary' : 'primary'} disabled={busy || !v.name || !v.ip} onClick={compose}>Make the compose file</Button></div>
          {file && (
            <Card>
              <CardHeader header={<Text weight="semibold">Start {file.container} on {file.host}</Text>} description="Save it as docker-compose.yml in an empty folder there (Docker Compose 2.17 or later), then run:" />
              <Mono>docker compose up -d --build</Mono>
              <Mono maxHeight={260}>{file.compose}</Mono>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <Button icon={<ArrowDownloadRegular />} onClick={() => download('docker-compose.yml', file.compose, 'text/yaml')}>Download</Button>
                <Button icon={<CopyRegular />} onClick={async () => { if (await copyText(file.compose)) notify.success('Copied'); }}>Copy</Button>
                <Button appearance="primary" onClick={() => onReady(file)}>It's running: continue</Button>
              </div>
              <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>The console signs in to it with a key only it has. The file holds just the public half.</Text>
            </Card>
          )}
        </>
      )}
      <details><summary style={{ cursor: 'pointer' }}>Good to know</summary>
        <ul style={{ margin: '8px 0', paddingLeft: 20 }}>
          <li>The container starts with the host. Its data is in Docker volumes that survive an update of the container; back them up like any DC (Backup &amp; restore &gt; DC backups works too).</li>
          <li>It gets one extra right, SYS_ADMIN, because Samba can't store Windows file permissions without it. Treat the host like a domain controller: whoever controls it controls the domain.</li>
          <li>To remove it later, remove the DC here first, then on the host: <code>{rmCommand('adac-dc-name')}</code></li>
        </ul>
      </details>
    </div>
  );
}
