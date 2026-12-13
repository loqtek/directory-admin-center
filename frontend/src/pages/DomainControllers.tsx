import React, { useEffect, useRef, useState } from 'react';
import { Badge, Button, Dropdown, Input, Option, Radio, RadioGroup, Switch, Tab, TabList, Text, Textarea, Tooltip } from '@fluentui/react-components';
import { ArrowSyncRegular, CheckmarkRegular, PlayRegular, SaveRegular, WindowConsoleRegular, ArrowUndoRegular, PlugConnectedRegular, DeleteRegular, ServerRegular } from '@fluentui/react-icons';
import { useNavigate } from 'react-router-dom';
import { RemoveDcDialog } from './ReplicationSetup.tsx';
import { ConnectDcDialog } from './FirstRun.tsx';
import { api } from '../api.ts';
import { DataTable, ErrText, ErrorBar, Info, Loading, Mono, Page, SelectField, SimpleDialog, errorText, useAsync, useUi } from '../components/common.tsx';
import type { SshTest } from '../components/DcForm.tsx';
import type { DcHealth } from '../types.ts';
import { SshTestResult } from '../components/DcForm.tsx';
import { useAuth } from '../App.tsx';
import { fmtDate } from '../util.ts';

// Let long DNS names wrap between labels instead of mid-word.
const breakAtDots = (s: string) => <span style={{ overflowWrap: 'normal', wordBreak: 'normal' }}>{(s || '').split('.').flatMap((p, i) => (i ? [<wbr key={i} />, `.${p}`] : [p]))}</span>;

interface ReplLink {
  direction: string;
  partner: string;
  naming_context: string;
  last_success: string;
  failures: number;
  result: string;
}

function Replication({ dc, allDcs }: { dc: DcHealth; allDcs: DcHealth[] }) {
  const { data, loading, error, reload } = useAsync(() => api.get<{ raw: string; links: ReplLink[] }>(`/api/dcs/${dc.id}/replication`), [dc.id]);
  const [source, setSource] = useState('');
  const [raw, setRaw] = useState(false);
  const [busy, setBusy] = useState(false);
  const { notify } = useUi();
  const replicate = async () => {
    setBusy(true);
    try { const r = await api.post<{ ok: boolean; output: string }>(`/api/dcs/${dc.id}/replicate`, { source }); if (r.ok) notify.success('Replication triggered', r.output.slice(0, 300)); else notify.error(new Error(r.output)); reload(); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <SelectField label={dc.type === 'windows' ? 'Source (empty = sync all partners)' : 'Replicate from'} value={source} onChange={setSource}
          options={[...(dc.type === 'windows' ? [{ value: '', label: 'All partners (/syncall)' }] : []), ...allDcs.filter((d) => d.id !== dc.id).map((d) => ({ value: d.host, label: d.name }))]} />
        <Button icon={<PlayRegular />} disabled={busy || (dc.type !== 'windows' && !source)} onClick={replicate}>Replicate now</Button>
        <Button icon={<ArrowSyncRegular />} onClick={reload}>Refresh</Button>
        <Switch label="Show raw output" checked={raw} onChange={(_, d) => setRaw(!!d.checked)} />
      </div>
      <ErrorBar error={error} />
      {loading ? <Loading /> : data && (raw ? <Mono maxHeight={500}>{data.raw}</Mono> : (
        <DataTable compact rows={data.links} getKey={(r) => `${r.direction}${r.partner}${r.naming_context}`} empty="No replication partners (single DC?)"
          columns={[
            { key: 'direction', label: 'Direction' }, { key: 'partner', label: 'Partner' }, { key: 'naming_context', label: 'Naming context' },
            { key: 'last_success', label: 'Last success' },
            { key: 'failures', label: 'Failures', render: (r) => (r.failures ? <Badge color="danger">{r.failures}</Badge> : <Badge color="success">0</Badge>) },
            { key: 'result', label: 'Last result' },
          ]} />
      ))}
    </div>
  );
}

interface ConfigFile {
  content: string;
  is_smb_conf?: boolean;
  backups?: string[];
}

interface Validation {
  ok: boolean;
  output: string;
}

function ConfigFiles({ dc }: { dc: DcHealth }) {
  const files = useAsync(() => api.get<string[]>(`/api/dcs/${dc.id}/files`), [dc.id]);
  const [path, setPath] = useState('');
  const file = useAsync(() => (path ? api.get<ConfigFile>(`/api/dcs/${dc.id}/file`, { path }) : null), [dc.id, path]);
  const [content, setContent] = useState('');
  const [validation, setValidation] = useState<Validation | null>(null);
  const [reload, setReload] = useState(true);
  const [busy, setBusy] = useState(false);
  const { notify, confirm } = useUi();
  useEffect(() => { if (files.data?.length && !path) setPath(files.data[0]); }, [files.data, path]);
  useEffect(() => { if (file.data) { setContent(file.data.content); setValidation(null); } }, [file.data]);
  const dirty = file.data && content !== file.data.content;
  const validate = async () => {
    try { setValidation(await api.post<Validation>(`/api/dcs/${dc.id}/file/validate`, { path, content })); } catch (e) { notify.error(e); }
  };
  const save = async () => {
    if (!file.data) return;
    if (!(await confirm({ title: 'Save configuration', message: `Write ${path} on ${dc.name}? A timestamped backup is kept.${file.data.is_smb_conf && reload ? ' Samba will reload its configuration.' : ''}` }))) return;
    setBusy(true);
    try {
      const r = await api.put<{ validation: Validation; reload?: { ok: boolean; output: string } }>(`/api/dcs/${dc.id}/file`, { path, content, reload });
      setValidation(r.validation);
      notify.success('Saved', r.reload ? (r.reload.ok ? 'Configuration reloaded' : `Reload: ${r.reload.output}`) : '');
      file.reload();
    } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const restore = async (backup: string) => {
    if (!(await confirm({ title: 'Restore backup', message: `Replace ${path} with ${backup}?` }))) return;
    try { await api.post(`/api/dcs/${dc.id}/file/restore`, { path, backup }); notify.success('Restored'); file.reload(); } catch (e) { notify.error(e); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <ErrorBar error={files.error} />
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <Dropdown value={path} selectedOptions={[path]} onOptionSelect={(_, d) => setPath(d.optionValue || '')} style={{ minWidth: 320 }}>
          {(files.data || []).map((f) => <Option key={f} value={f}>{f}</Option>)}
        </Dropdown>
        {file.data?.is_smb_conf && <Button icon={<CheckmarkRegular />} onClick={validate}>Validate (testparm)</Button>}
        {file.data?.is_smb_conf && <Switch label="Reload Samba after save" checked={reload} onChange={(_, d) => setReload(!!d.checked)} />}
        <Button appearance="primary" icon={<SaveRegular />} disabled={!dirty || busy} onClick={save}>Save</Button>
        {dirty && <Button onClick={() => setContent(file.data?.content || '')}>Discard</Button>}
      </div>
      <ErrorBar error={file.error} />
      {file.loading ? <Loading /> : file.data && (
        <Textarea value={content} onChange={(e) => setContent(e.target.value)} rows={26} resize="vertical"
          style={{ fontFamily: 'Cascadia Code, Consolas, monospace', fontSize: 12 }} textarea={{ spellCheck: false }} />
      )}
      {validation && (
        <Info intent={validation.ok ? 'success' : 'error'} title={validation.ok ? 'testparm: configuration OK' : 'testparm reported problems'}>
          <Mono maxHeight={240}>{validation.output}</Mono>
        </Info>
      )}
      {!!file.data?.backups?.length && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <Text weight="semibold">Backups</Text>
          {file.data.backups.map((b: string) => <div key={b} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}><code style={{ fontSize: 12 }}>{b}</code><Button size="small" icon={<ArrowUndoRegular />} onClick={() => restore(b)}>Restore</Button></div>)}
        </div>
      )}
    </div>
  );
}

function Services({ dc }: { dc: DcHealth }) {
  const { data, loading, error, reload } = useAsync(() => api.get<{ name: string; description: string; state: string }[]>(`/api/dcs/${dc.id}/services`), [dc.id]);
  const { notify, confirm } = useUi();
  const act = async (name: string, action: string) => {
    if (!(await confirm({ title: `${action} ${name}`, message: `${action} ${name} on ${dc.name}? Directory services may be briefly unavailable on this DC.` }))) return;
    try { await api.post(`/api/dcs/${dc.id}/services`, { name, action }); notify.success(`${name}: ${action} done`); reload(); } catch (e) { notify.error(e); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <ErrorBar error={error} />
      <DataTable compact rows={data} loading={loading} getKey={(r) => r.name} empty="No known services found"
        columns={[
          { key: 'name', label: 'Service' }, { key: 'description', label: 'Description' },
          { key: 'state', label: 'State', render: (r) => <Badge appearance="tint" color={r.state === 'active' || r.state === 'running' ? 'success' : 'danger'}>{r.state}</Badge> },
          { key: 'x', label: '', render: (r) => r.name !== 'samba-process' && (
            <span style={{ display: 'inline-flex', gap: 4 }}>
              <Button size="small" onClick={() => act(r.name, 'restart')}>Restart</Button>
              <Button size="small" onClick={() => act(r.name, 'start')}>Start</Button>
              <Button size="small" onClick={() => act(r.name, 'stop')}>Stop</Button>
            </span>
          ) },
        ]} />
    </div>
  );
}

function Console({ dc }: { dc: DcHealth }) {
  const [mode, setMode] = useState(dc.type === 'samba' ? 'samba-tool' : 'shell');
  const [cmd, setCmd] = useState('');
  const [history, setHistory] = useState<{ cmd: string; out: string; code: number }[]>([]);
  const [busy, setBusy] = useState(false);
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { end.current?.scrollIntoView({ behavior: 'smooth' }); }, [history]);
  const run = async () => {
    if (!cmd.trim()) return;
    setBusy(true);
    const url = mode === 'samba-tool' ? `/api/dcs/${dc.id}/samba-tool` : `/api/dcs/${dc.id}/exec`;
    try {
      const r = await api.post<{ stdout?: string; stderr?: string; code: number }>(url, { command: cmd });
      setHistory((h) => [...h, { cmd: (mode === 'samba-tool' ? 'samba-tool ' : '') + cmd, out: (r.stdout || '') + (r.stderr ? `\n${r.stderr}` : ''), code: r.code }]);
    } catch (e) { setHistory((h) => [...h, { cmd, out: errorText(e), code: -1 }]); } finally { setBusy(false); setCmd(''); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <Info intent="warning">Commands run on {dc.name} as the configured SSH user{mode === 'samba-tool' ? ' — samba-tool authenticates as you' : ''}. Every command is written to the audit log.</Info>
      {dc.type === 'samba' && (
        <RadioGroup layout="horizontal" value={mode} onChange={(_, d) => setMode(d.value)}>
          <Radio value="samba-tool" label="samba-tool (as you)" />
          <Radio value="shell" label="Shell" />
        </RadioGroup>
      )}
      <div style={{ background: '#1e1e1e', color: '#d4d4d4', fontFamily: 'Cascadia Code, Consolas, monospace', fontSize: 12, padding: 12, borderRadius: 4, minHeight: 300, maxHeight: '55vh', overflow: 'auto' }}>
        {history.length === 0 && <div style={{ opacity: 0.6 }}>{mode === 'samba-tool' ? 'Try: domain level show · fsmo show · user list · dbcheck --cross-ncs' : dc.type === 'windows' ? 'PowerShell. Try: Get-ADDomainController -Filter * | ft Name,Site' : 'Try: samba --version · systemctl status samba-ad-dc'}</div>}
        {history.map((h, i) => (
          <div key={i} style={{ marginBottom: 8 }}>
            <div style={{ color: '#4fc1ff' }}>{dc.type === 'windows' ? 'PS> ' : '$ '}{h.cmd}</div>
            <pre style={{ margin: 0, whiteSpace: 'pre-wrap', color: h.code === 0 ? '#d4d4d4' : '#f48771' }}>{h.out}</pre>
          </div>
        ))}
        <div ref={end} />
      </div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Input style={{ flex: 1, fontFamily: 'monospace' }} value={cmd} onChange={(e) => setCmd(e.target.value)} contentBefore={mode === 'samba-tool' ? <span style={{ fontFamily: 'monospace' }}>samba-tool</span> : undefined}
          onKeyDown={(e) => e.key === 'Enter' && !busy && run()} placeholder="Command" />
        <Button appearance="primary" icon={<WindowConsoleRegular />} disabled={busy} onClick={run}>{busy ? 'Running…' : 'Run'}</Button>
      </div>
    </div>
  );
}

export default function DomainControllers() {
  const { me, refresh } = useAuth();
  const health = useAsync(() => api.get<DcHealth[]>('/api/dcs/health'), []);
  const [selected, setSelected] = useState<number | null>(null);
  const [tab, setTab] = useState('replication');
  const { notify } = useUi();
  const dcs = health.data || [];
  const dc = dcs.find((d) => d.id === selected);
  const setActive = async (id: number) => {
    try { await api.post('/api/auth/dc', { dc_id: id }); await refresh(); notify.success('Now connected to this DC'); } catch (e) { notify.error(e); }
  };
  const [sshTest, setSshTest] = useState<{ name?: string; running?: boolean; result?: SshTest } | null>(null);
  const [removing, setRemoving] = useState<DcHealth | null>(null);
  const [connecting, setConnecting] = useState(false);
  const navigate = useNavigate();
  const canRemove = (me.permissions || []).includes('dcs.add');
  const testSsh = async (id: number) => {
    const name = dcs.find((d) => d.id === id)?.name;
    setSshTest({ name, running: true });
    try { setSshTest({ name, result: await api.get<SshTest>(`/api/dcs/${id}/ssh-test`) }); } catch (e) { setSshTest(null); notify.error(e); }
  };
  return (
    <Page title="Domain controllers" description="Health, replication, configuration (smb.conf), services and a remote console for each DC."
      commands={[
        { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: health.reload },
        (me.permissions || []).includes('settings.manage') && { label: 'Connect an existing DC', icon: <PlugConnectedRegular />, onClick: () => setConnecting(true) },
        canRemove && { label: 'Add a new DC', icon: <ServerRegular />, onClick: () => navigate('/replication/add-dc') },
      ]}>
      {connecting && <ConnectDcDialog onClose={() => setConnecting(false)} onConnected={(d) => { setConnecting(false); notify.success(`${d.name} connected`); health.reload(); refresh(); }} />}
      <ErrorBar error={health.error} />
      {dcs.filter((d) => d.ambiguous).map((d) => (
        <Info key={d.id} intent="warning" title={`${d.name} doesn't point at one specific DC`}>
          Its host, {d.host}, {d.host.toLowerCase() === (d.domain || '').toLowerCase() ? 'is the domain name, which' : ''} leads to every domain controller, so LDAP and SSH can reach a different DC each time,
          and replication, SYSVOL and DC removal can't tell which DC this entry is (they show it as needing SSH).
          In Settings &gt; Domain controllers, change its host{d.ssh ? ' and SSH host' : ''} to that DC's own name (like dc01.{d.domain || 'example.com'}) or its IP address.
        </Info>
      ))}
      <DataTable rows={dcs} loading={health.loading} getKey={(r) => r.id} onOpen={(r) => setSelected(r.id)}
        columns={[
          { key: 'name', label: 'Name', primary: true, render: (r) => <span>{r.name}{me.dc?.id === r.id && <Badge appearance="tint" color="brand" style={{ marginLeft: 6 }}>Connected</Badge>}{r.default && <Badge appearance="outline" style={{ marginLeft: 6 }}>Default</Badge>}</span> },
          { key: 'host', label: 'Host', render: (r) => breakAtDots(r.host) },
          { key: 'type', label: 'Platform', render: (r) => (r.type === 'windows' ? 'Windows' : 'Samba') },
          { key: 'ok', label: 'Status', render: (r) => (r.ok ? <Badge color="success" appearance="tint">Online · {r.latency_ms} ms</Badge> : <ErrText>{r.error || 'Offline'}</ErrText>) },
          // USNs are local to each DC and can't be compared between DCs; replication health is on the Replication tab.
          { key: 'usn', label: 'Highest USN', render: (r) => r.usn || '' },
          { key: 'gc', label: 'GC', render: (r) => (r.gc ? 'Yes' : '') },
          { key: 'time', label: 'DC time', render: (r) => fmtDate(r.time) },
          { key: 'ssh', label: 'SSH', render: (r) => (r.ssh ? 'Configured' : '—') },
          { key: 'x', label: '', render: (r) => (
            <span style={{ display: 'inline-flex', gap: 4 }}>
              {me.dc?.id !== r.id && <Button size="small" icon={<PlugConnectedRegular />} disabled={!r.ok} onClick={() => setActive(r.id)}>Connect</Button>}
              {r.ssh && <Button size="small" disabled={sshTest?.running} onClick={() => testSsh(r.id)}>{sshTest?.running && sshTest.name === r.name ? 'Testing…' : 'Test SSH'}</Button>}
              {canRemove && r.type !== 'windows' && (
                <Tooltip content="Remove this DC from the domain (demote it)" relationship="label">
                  <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => setRemoving(r)} />
                </Tooltip>
              )}
            </span>
          ) },
        ]} />
      {removing && <RemoveDcDialog dc={removing} onClose={() => setRemoving(null)} onDone={() => { health.reload(); refresh(); }} />}
      {sshTest && (
        <SimpleDialog open wide title={`SSH test · ${sshTest.name}`} onClose={() => setSshTest(null)}>
          {sshTest.running ? <Loading label="Checking DNS, port, handshake, sign-in and tools… (up to ~30 s)" /> : <SshTestResult result={sshTest.result} />}
        </SimpleDialog>
      )}
      {dc && (
        <>
          <Text size={500} weight="semibold" style={{ marginTop: 12 }}>{dc.name}</Text>
          {!dc.ssh ? <Info intent="warning">SSH is not configured for this DC. Configure it in Settings &gt; Domain controllers to manage replication, config files, services and the console.</Info> : (
            <>
              <TabList selectedValue={tab} onTabSelect={(_, d) => setTab(String(d.value))}>
                <Tab value="replication">Replication</Tab>
                <Tab value="files">Configuration files</Tab>
                <Tab value="services">Services</Tab>
                <Tab value="console">Console</Tab>
              </TabList>
              {tab === 'replication' && (
                <>
                  <Info>Replication status for all DCs, topology, settings and logs are on the <a href="/replication/status">Replication</a> page. Raw showrepl output for this DC:</Info>
                  <Replication dc={dc} allDcs={dcs} key={`r${dc.id}`} />
                </>
              )}
              {tab === 'files' && <ConfigFiles dc={dc} key={`f${dc.id}`} />}
              {tab === 'services' && <Services dc={dc} key={`s${dc.id}`} />}
              {tab === 'console' && <Console dc={dc} key={`c${dc.id}`} />}
            </>
          )}
        </>
      )}
    </Page>
  );
}
