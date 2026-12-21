import React, { useEffect, useRef, useState } from 'react';
import { DockerServer, WhereChoice } from '../components/DockerDc.tsx';
import type { PreparedDc } from '../components/DockerDc.tsx';
import { useNavigate } from 'react-router-dom';
import { Badge, Button, Card, CardHeader, Checkbox, Field, Radio, RadioGroup, Spinner, Text, Textarea, Tooltip, tokens } from '@fluentui/react-components';
import {
  ArrowSyncRegular, CheckmarkCircleFilled, DismissCircleFilled, WarningFilled, CircleRegular, SubtractCircleRegular,
  PlayRegular, ServerRegular, ShieldKeyholeRegular, DeleteRegular, WindowConsoleRegular, CopyRegular, WrenchRegular,
} from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Loading, Mono, Page, SelectField, SimpleDialog, TextField, useAsync, useUi } from '../components/common.tsx';
import { fmtTs } from '../util.ts';
import { ConnectDcDialog } from './FirstRun.tsx';
import { useAuth } from '../App.tsx';

// ------------------------------------------------------------------ shapes shared with FirstRun
/** A check or a job step, with its state. */
export interface CheckItem {
  id: string;
  label: string;
  state: string;
  detail?: string;
  seconds?: number;
  has_log?: boolean;
  log?: string;
}

/** One line of a job's live log: our own narration, a command, or command output. */
export interface LogEntry {
  t: number;
  k: 'say' | 'cmd' | 'out';
  x: string;
}

export interface JobResult {
  name: string;
  domain?: string;
  username?: string;
  ip?: string;
}

/** A background job on the server (adding/removing a DC, creating a domain). */
export interface Job {
  id: string;
  kind?: string;
  title?: string;
  state: 'running' | 'done' | 'failed';
  steps: CheckItem[];
  result?: JobResult;
  error?: string;
  log?: LogEntry[];
  log_from: number;
  created?: number;
}

/** Whether a server's disk can hold Samba's ACLs, and how to fix it (fscheck.py). */
export interface FsInfo {
  ok?: boolean | null;
  error?: string;
  summary?: string;
  privileged?: boolean;
  problems?: string[];
  fix?: { kind: 'lxc' | 'vm' | 'other'; id?: string; steps: { title: string; where?: string; commands: string[]; note?: string }[] };
}

export interface ServerFacts {
  name: string;
  domain: string;
  netbios?: string;
  new_fqdn?: string;
  site?: string;
  via?: string;
  existing_dc?: boolean;
  fs?: FsInfo;
}

/** Read-only checks before a job changes a server. */
export interface ServerPreflight {
  /** The key was read inside the container itself, so nobody has to compare it. */
  known_key?: boolean;
  ok: boolean;
  checks: CheckItem[];
  facts: ServerFacts;
  host_key: string;
  fingerprint: string;
}

const agoTs = (ts: number | null | undefined, now?: number) => {
  if (!ts) return 'Never';
  const s = Math.max(0, (now || Date.now() / 1000) - ts);
  if (s < 60) return `${Math.round(s)} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
};

// ------------------------------------------------------------------ SYSVOL replication
type ReplColor = 'success' | 'informative' | 'warning' | 'danger' | 'brand' | 'subtle';
const REPL: Record<string, [ReplColor, string]> = {
  ok: ['success', 'Replication enabled'],
  pending: ['informative', 'Enabled · not run yet'],
  stale: ['warning', 'Enabled · stalled'],
  unverified: ['warning', 'Enabled · not verified'],
  error: ['danger', 'Enabled · failing'],
  off: ['subtle', 'Not enabled'],
  source: ['brand', 'Master copy (PDC)'],
  windows: ['informative', 'DFS-R (Windows)'],
  unknown: ['warning', 'Unknown'],
};

function ReplBadge({ state }: { state: string }) {
  const [color, label] = REPL[state] || ['informative', state];
  return <Badge appearance={state === 'off' ? 'outline' : 'tint'} color={color === 'subtle' ? 'informative' : color}>{label}</Badge>;
}

/** A DC's row on the SYSVOL replication page. */
interface ReplRow {
  host: string;
  name: string;
  type: string;
  ssh: boolean;
  configured: boolean;
  is_pdc: boolean;
  state: string;
  detail?: string;
  installed?: boolean;
  last_ok?: number | null;
  last_run?: number;
  clock?: number;
  interval?: number;
  scheduler?: string;
  log?: string;
}

export function SysvolReplication() {
  const { data, loading, error, reload } = useAsync(() => api.get<{ pdc: string; dcs: ReplRow[]; enabled: boolean; all_ok: boolean }>('/api/replication/sysvol-repl'), []);
  const [busy, setBusy] = useState<string | null>(null);
  const [log, setLog] = useState<ReplRow | null>(null);
  const [interval, setIntervalMin] = useState('5');
  const [fixFor, setFixFor] = useState<ReplRow | null>(null);
  const [testFor, setTestFor] = useState<ReplRow | null>(null);
  const { notify, confirm } = useUi();
  const rows = data?.dcs || [];
  const candidates = rows.filter((d) => d.type !== 'windows' && !d.is_pdc);

  const act = async (kind: 'run' | 'enable' | 'disable', d: ReplRow) => {
    if (kind === 'disable' && !(await confirm({ title: `Stop SYSVOL replication on ${d.name}`,
      message: `Removes the pull job from ${d.host} and withdraws its key from the PDC emulator. ${d.name}'s Group Policy files will no longer follow the PDC.` }))) return;
    setBusy(`${kind}:${d.host}`);
    try {
      const r = await api.post<{ state: string; changed?: number; detail?: string }>(`/api/replication/sysvol-repl/${kind}`, { host: d.host, interval: Number(interval) });
      if (kind === 'disable') notify.success(`SYSVOL replication stopped on ${d.name}`);
      else if (r.state === 'ok') notify.success(kind === 'run' ? `${d.name} pulled SYSVOL from the PDC` : `SYSVOL replication is running on ${d.name}`,
        r.changed ? `${r.changed} change(s) applied` : 'Already identical');
      else notify.error({ message: r.detail });
      reload();
    } catch (e) { notify.error(e); } finally { setBusy(null); }
  };
  const enableAll = async () => {
    setBusy('all');
    try {
      const r = await api.post<{ results: { host: string; ok: boolean; detail?: string }[] }>('/api/replication/sysvol-repl/enable-all', { interval: Number(interval) });
      const bad = r.results.filter((x) => !x.ok);
      if (bad.length) notify.error({ message: bad.map((x) => `${x.host}: ${x.detail}`).join('\n') });
      else notify.success(`SYSVOL replication is running on ${r.results.length} DC(s)`);
      reload();
    } catch (e) { notify.error(e); } finally { setBusy(null); }
  };

  const names = (st: string[]) => candidates.filter((d) => st.includes(d.state)).map((d) => d.name);
  const failing = names(['error', 'stale']);
  const off = names(['off']);
  const unknown = names(['unknown']);
  const unverified = names(['unverified']);
  const verdict: { intent: 'info' | 'success' | 'error' | 'warning'; title: string; text: string } | null = !data ? null
    : candidates.length === 0 ? { intent: 'info', title: 'Nothing to replicate', text: 'There are no other Samba DCs besides the PDC emulator.' }
      : data.all_ok ? { intent: 'success', title: `SYSVOL replication is working on all ${candidates.length} Samba DC(s)`, text: `Each DC pulls the Group Policy files and logon scripts from ${data.pdc} on its own schedule; the console isn't involved.` }
        : failing.length ? { intent: 'error', title: `SYSVOL replication is failing on ${failing.join(', ')}`, text: 'Open the row\'s Last log to see why. Until it\'s fixed, GPO changes don\'t reach that DC.' }
          : !data.enabled ? { intent: 'warning', title: 'SYSVOL isn\'t replicated between your Samba DCs', text: 'Samba replicates the directory (users, groups, GPO objects) by itself, but not the SYSVOL share with the GPO files. Without replication, GPO changes only reach the DC they were made on.' }
            : unverified.length && !off.length ? { intent: 'warning', title: `Not verified on ${unverified.join(', ')}`, text: 'The files are copied, but it isn\'t confirmed that their permissions were applied. Choose Run now on each of these DCs to find out, or Test for a full check.' }
            : { intent: 'warning', title: off.length ? `Not set up on ${off.join(', ')}` : `Status unknown for ${unknown.join(', ')}`,
              text: off.length ? 'The other DCs replicate SYSVOL, but GPO changes won\'t reach these.' : 'Configure SSH for these DCs so their status can be read.' };

  return (
    <Page title="SYSVOL replication"
      description="Keeps Group Policy files and logon scripts identical on every Samba DC. Each DC runs its own job that pulls from the PDC emulator; this page sets it up and shows whether it's working."
      commands={[
        { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload },
        { label: busy === 'all' ? 'Setting up…' : 'Set up on all Samba DCs', icon: <PlayRegular />, onClick: enableAll, disabled: !!busy || candidates.length === 0 },
      ]}>
      <ErrorBar error={error} />
      {loading && !data && <Loading label="Reading each DC's replication status over SSH…" />}
      {verdict && <Info intent={verdict.intent} title={verdict.title}>{verdict.text}</Info>}
      {data && (
        <>
          <DataTable rows={rows} getKey={(r) => r.host}
            columns={[
              { key: 'name', label: 'Domain controller', render: (r) => <span><b>{r.name}</b><br /><Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>{r.host}</Text></span> },
              { key: 'state', label: 'SYSVOL replication', render: (r) => <ReplBadge state={r.state} /> },
              { key: 'last_ok', label: 'Last sync', render: (r) => (r.installed ? (
                <span style={{ whiteSpace: 'nowrap' }}>{r.last_ok ? fmtTs(r.last_ok, false) : 'Never'}
                  {r.last_ok && <Text size={200} style={{ display: 'block', color: tokens.colorNeutralForeground3 }}>{agoTs(r.last_ok, r.clock)}</Text>}</span>
              ) : '—') },
              { key: 'detail', label: 'Status', render: (r) => (
                <span>{r.detail}{r.installed && <Text size={200} style={{ display: 'block', color: tokens.colorNeutralForeground3 }}>
                  Checks every {r.interval} min via {r.scheduler}{r.last_run && r.last_run !== r.last_ok ? ` · last attempt ${fmtTs(r.last_run, false)}` : ''}</Text>}</span>
              ) },
              { key: 'x', label: '', render: (r) => {
                if (r.type === 'windows' || (r.is_pdc && !r.ssh)) return null;
                if (r.is_pdc) return <Button size="small" icon={<ShieldKeyholeRegular />} disabled={!!busy} onClick={() => setTestFor(r)}>Test</Button>;
                if (!r.ssh) return <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>{r.configured ? 'Needs SSH (Settings > Domain controllers)' : `No console entry for ${r.host} (Settings > Domain controllers)`}</Text>;
                return (
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                    {r.installed ? (
                      <>
                        <Button size="small" icon={busy === `run:${r.host}` ? <Spinner size="extra-tiny" /> : <PlayRegular />} disabled={!!busy} onClick={() => act('run', r)}>Run now</Button>
                        <Button size="small" icon={<ShieldKeyholeRegular />} disabled={!!busy} onClick={() => setTestFor(r)}>Test</Button>
                        {r.log && <Button size="small" appearance="subtle" onClick={() => setLog(r)}>Last log</Button>}
                        <Tooltip content="Stop replicating SYSVOL to this DC" relationship="label">
                          <Button size="small" appearance="subtle" icon={<DeleteRegular />} disabled={!!busy} onClick={() => act('disable', r)} />
                        </Tooltip>
                        {r.state === 'error' && /PDC emulator is now/.test(r.detail || '') &&
                          <Button size="small" appearance="primary" disabled={!!busy} onClick={() => act('enable', r)}>Follow the new PDC</Button>}
                        {r.state === 'error' && !/PDC emulator is now/.test(r.detail || '') &&
                          <Button size="small" appearance="primary" icon={<WrenchRegular />} onClick={() => setFixFor(r)}>How to fix</Button>}
                      </>
                    ) : (
                      <Button size="small" appearance="primary" icon={busy === `enable:${r.host}` ? <Spinner size="extra-tiny" /> : <PlayRegular />} disabled={!!busy} onClick={() => act('enable', r)}>
                        {busy === `enable:${r.host}` ? 'Setting up…' : 'Set up'}</Button>
                    )}
                  </div>
                );
              } },
            ]} />
          <div style={{ maxWidth: 260 }}>
            <SelectField label="Pull interval for new setups" value={interval} onChange={setIntervalMin}
              options={['1', '2', '5', '10', '15', '30', '60'].map((v) => ({ value: v, label: `Every ${v} min` }))} />
          </div>
          <Card>
            <CardHeader header={<Text weight="semibold">How it works</Text>} />
            <ul style={{ margin: 0, paddingLeft: 18, lineHeight: 1.6 }}>
              <li>The <b>PDC emulator</b> ({data.pdc}) holds the master copy. GPMC and this console make GPO changes there; changes the console makes on another DC are copied to the PDC right away.</li>
              <li>Every other Samba DC gets <code>/usr/local/sbin/adac-sysvol-pull</code>, run by a systemd timer or cron. It pulls SYSVOL with <code>rsync</code> over SSH and re-applies the SYSVOL permissions when something changed. It keeps running when the console is down.</li>
              <li>Each DC signs in to the PDC with its own key, which the PDC only accepts for a read-only copy of SYSVOL.</li>
              <li>If the PDC role moves to another DC, the rows show <i>Failing</i> until you choose <b>Follow the new PDC</b>.</li>
              <li>Group Policy &gt; SYSVOL consistency compares the actual files on every DC, independently of this job.</li>
            </ul>
          </Card>
        </>
      )}
      {fixFor && <FixDialog dc={fixFor} onClose={() => setFixFor(null)} onRetry={() => { setFixFor(null); act('run', fixFor); }} />}
      {testFor && (
        <SimpleDialog open wide title={`Test ${testFor.name}`} onClose={() => setTestFor(null)} actions={<Button onClick={() => setTestFor(null)}>Close</Button>}>
          <DcTest host={testFor.host} name={testFor.name} />
        </SimpleDialog>
      )}
      <SimpleDialog open={!!log} wide title={`Last run on ${log?.name}`} onClose={() => setLog(null)}
        actions={<Button onClick={() => setLog(null)}>Close</Button>}>
        <Mono>{log?.log || '(empty)'}</Mono>
      </SimpleDialog>
    </Page>
  );
}

/** Why a DC's SYSVOL replication fails, from a fresh check of its disk, plus the last run's log. */
function FixDialog({ dc, onClose, onRetry }: { dc: ReplRow; onClose: () => void; onRetry: () => void }) {
  const q = useAsync(() => api.get<FsInfo>(`/api/replication/sysvol-repl/fs-check?host=${encodeURIComponent(dc.host)}`), [dc.host]);
  const fs = q.data;
  return (
    <SimpleDialog open wide title={`SYSVOL replication on ${dc.name}: how to fix`} onClose={onClose}
      actions={<><Button appearance="primary" icon={<PlayRegular />} onClick={onRetry}>Run now</Button><Button onClick={onClose}>Close</Button></>}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <Text><b>Last result:</b> {dc.detail}</Text>
        <ErrorBar error={q.error} />
        {q.loading && <Loading label={`Testing ACLs and extended attributes on ${dc.name}…`} />}
        {fs && fs.ok == null && <Info intent="warning" title="Couldn't test its disk">{fs.error}</Info>}
        {fs && fs.ok != null && (fs.fix ? <FsFix fs={fs} /> : (
          <Info intent="success" title="Its disk can hold Samba's ACLs">
            {fs.summary}. The problem is elsewhere: see the log below (usually SSH to the PDC, or the PDC's SYSVOL path).
          </Info>
        ))}
        {dc.log && <><Text weight="semibold">Last run's log</Text><Mono maxHeight={260}>{dc.log}</Mono></>}
      </div>
    </SimpleDialog>
  );
}

// ------------------------------------------------------------------ add a domain controller
const STEP_ICON: Record<string, React.ReactElement> = {
  ok: <CheckmarkCircleFilled color={tokens.colorPaletteGreenForeground1} />,
  warn: <WarningFilled color={tokens.colorPaletteMarigoldForeground1} />,
  fail: <DismissCircleFilled color={tokens.colorPaletteRedForeground1} />,
  running: <Spinner size="extra-tiny" />,
  pending: <CircleRegular color={tokens.colorNeutralForeground4} />,
  skipped: <SubtractCircleRegular color={tokens.colorNeutralForeground4} />,
};

export function CheckList({ items, onLog }: { items: CheckItem[]; onLog?: (step: CheckItem) => void }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {items.map((c) => (
        <div key={c.id} style={{ display: 'grid', gridTemplateColumns: '22px 1fr', gap: 8, alignItems: 'start' }}>
          <span style={{ paddingTop: 2 }}>{STEP_ICON[c.state] || STEP_ICON.pending}</span>
          <div>
            <Text weight="semibold" style={{ color: c.state === 'pending' || c.state === 'skipped' ? tokens.colorNeutralForeground3 : undefined }}>
              {c.label}{c.seconds ? <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}> · {c.seconds}s</Text> : null}</Text>
            {c.detail && <Text size={200} style={{ display: 'block', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', color: c.state === 'fail' ? tokens.colorPaletteRedForeground1 : tokens.colorNeutralForeground2 }}>{c.detail}</Text>}
            {onLog && (c.has_log || c.log) && <Button size="small" appearance="transparent" style={{ padding: 0, minWidth: 0 }} onClick={() => onLog(c)}>Show output</Button>}
          </div>
        </div>
      ))}
    </div>
  );
}

/** Polls a DC job; collects its live log incrementally. */
export function useJob(jobId: string | null, base = '/api/replication/new-dc/jobs'): { job: Job | null; log: LogEntry[] } {
  const [job, setJob] = useState<Job | null>(null);
  const [log, setLog] = useState<LogEntry[]>([]);
  const next = useRef(0);
  useEffect(() => {
    setJob(null); setLog([]); next.current = 0;
    if (!jobId) return undefined;
    let stop = false; let t: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      try {
        const j = await api.get<Job>(`${base}/${jobId}?since=${next.current}`);
        if (stop) return;
        if (j.log?.length) {
          next.current = j.log_from + j.log.length;
          setLog((l) => [...l, ...(j.log || [])].slice(-6000));
        }
        setJob(j);
        if (j.state === 'running') t = setTimeout(tick, 1200);
      } catch {
        if (!stop) t = setTimeout(tick, 4000);
      }
    };
    tick();
    return () => { stop = true; clearTimeout(t); };
  }, [jobId, base]);
  return { job, log };
}

const hhmmss = (t: number) => new Date(t * 1000).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });

/** Terminal-style live log: our own steps (timestamped), the commands, and their output as it arrives. */
export function LiveLog({ log, running, height = 380 }: { log: LogEntry[]; running?: boolean; height?: number }) {
  const ref = useRef<HTMLPreElement>(null);
  const [follow, setFollow] = useState(true);
  useEffect(() => { if (follow && ref.current) ref.current.scrollTop = ref.current.scrollHeight; }, [log, follow]);
  const parts: React.ReactNode[] = [];
  let atLineStart = true;
  log.forEach((e, i) => {
    if (e.k === 'out') {
      parts.push(<span key={i} style={{ color: '#c8c8c8' }}>{e.x}</span>);
      atLineStart = e.x.endsWith('\n');
      return;
    }
    if (!atLineStart) parts.push('\n');
    const head = e.k === 'say' && /^[▶✔⚠✖–]/.test(e.x);
    const color = e.k === 'cmd' ? '#6cb6ff' : /^✖|^Stopped/.test(e.x) ? '#ff7b72' : /^⚠/.test(e.x) ? '#e3b341' : /^✔|^Finished/.test(e.x) ? '#56d364' : '#e6e6e6';
    parts.push(
      <span key={i}>
        <span style={{ color: '#8b949e' }}>[{hhmmss(e.t)}] </span>
        <span style={{ color, fontWeight: head ? 600 : 400 }}>{e.k === 'cmd' ? `$ ${e.x}` : e.x}</span>{'\n'}
      </span>,
    );
    atLineStart = true;
  });
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
        <Text weight="semibold">Live log</Text>
        {running && <Spinner size="extra-tiny" label="running" labelPosition="after" />}
        <div style={{ flex: 1 }} />
        <Checkbox label="Follow" checked={follow} onChange={(_, d) => setFollow(!!d.checked)} />
      </div>
      <pre ref={ref} onScroll={(e) => {
        const el = e.currentTarget;
        const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 30;
        if (!atBottom && follow) setFollow(false);
        if (atBottom && !follow) setFollow(true);
      }}
        style={{ background: '#0d1117', color: '#e6e6e6', fontFamily: 'Cascadia Code, Consolas, monospace', fontSize: 12, lineHeight: 1.45,
          padding: 12, borderRadius: 6, height, overflow: 'auto', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0 }}>
        {parts.length ? parts : 'Waiting for output…'}
      </pre>
    </div>
  );
}

/** "Show output" for one step (fetched on demand: jobs keep per-step logs server-side). */
export function StepOutput({ jobId, step, onClose, base = '/api/replication/new-dc/jobs' }: { jobId: string | null; step: CheckItem; onClose: () => void; base?: string }) {
  const q = useAsync<{ log?: string }>(() => (jobId ? api.get<{ log?: string }>(`${base}/${jobId}/steps/${step.id}/log`) : Promise.resolve({ log: step.log })), [step.id]);
  return (
    <SimpleDialog open wide title={step.label} onClose={onClose} actions={<Button onClick={onClose}>Close</Button>}>
      {q.loading ? <Loading /> : <Mono>{q.data?.log || '(no output)'}</Mono>}
    </SimpleDialog>
  );
}

export function CopyBlock({ lines, disabled }: { lines: string[]; disabled?: boolean }) {
  const { notify } = useUi();
  const text = lines.join('\n');
  return (
    <div style={{ position: 'relative' }}>
      <pre style={{ background: '#0d1117', color: '#e6e6e6', fontFamily: 'Cascadia Code, Consolas, monospace', fontSize: 12,
        padding: '10px 70px 10px 12px', borderRadius: 6, margin: 0, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
        {lines.map((l, i) => <div key={i} style={{ color: l.startsWith('#') ? '#8b949e' : undefined }}>{l}</div>)}
      </pre>
      <Button size="small" icon={<CopyRegular />} disabled={disabled} style={{ position: 'absolute', top: 6, right: 6 }}
        onClick={async () => { await navigator.clipboard.writeText(text.split('\n').filter((l) => !l.startsWith('#')).join('\n')); notify.success('Copied'); }}>Copy</Button>
    </div>
  );
}

/** Real test of one DC: disk, Samba's ACLs, SYSVOL permissions, files vs. the PDC, SMB. Runs when mounted. */
function DcTest({ host, name }: { host: string; name: string }) {
  const q = useAsync(() => api.post<{ verdict: string; checks: CheckItem[]; fs?: FsInfo }>('/api/replication/sysvol-repl/test', { host }), [host]);
  const r = q.data;
  const bad = r?.checks.filter((c) => c.state === 'fail').length;
  const head: ['success' | 'warning' | 'error', string] | null = !r ? null : r.verdict === 'ok' ? ['success', `${name} passed every check`]
    : r.verdict === 'warn' ? ['warning', `${name} works, with something to look at`]
      : ['error', `${name} is not OK: ${bad} check${bad === 1 ? '' : 's'} failed`];
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <ErrorBar error={q.error} />
      {q.loading && <Loading label={`Testing ${name}: disk, Samba permissions, files, network… (up to a minute)`} />}
      {r && head && !q.loading && (
        <>
          <Info intent={head[0]} title={head[1]}>
            This covers Group Policy files and their permissions. To test that users and groups replicate, use Test replication in Replication &gt; Status.
          </Info>
          <CheckList items={r.checks} />
          {r.fs?.fix && <FsFix fs={r.fs} />}
          <div><Button icon={<ArrowSyncRegular />} onClick={q.reload}>Test again</Button></div>
        </>
      )}
    </div>
  );
}

const PX_ID = /^[1-9]\d{2,8}$/;
const PX_STORAGE = /^[A-Za-z][A-Za-z0-9._-]*$/;
const PX_ARCHIVE = /^(\/|[A-Za-z][A-Za-z0-9._-]*:)[A-Za-z0-9._:\/-]+$/; // /path/to/archive or storage:backup/archive

/** Commands for pve's root shell. Everything that goes into them is checked against the patterns above. */
interface CommandStep {
  title: string;
  where?: string;
  note?: string;
  lines: string[];
}

function lxcSteps({ id, backup, disk, archive, restore }: { id: string; backup: string; disk: string; archive: string; restore: boolean }): CommandStep[] {
  const today = `-e "$(date +%Y_%m_%d)" -e "$(date -u +%Y-%m-%d)"`;
  const steps: CommandStep[] = [{
    title: 'Shut it down and back it up',
    note: 'If it says it\'s already stopped, that\'s fine. Don\'t start the container again until the last step: changes it makes after the backup would be lost, which breaks replication.',
    lines: [`pct shutdown ${id}`, `vzdump ${id} --mode stop --compress zstd --storage ${backup}`],
  }];
  if (restore) {
    steps.push({
      title: 'Restore it as a privileged container',
      note: (archive ? 'Uses the backup file you entered' : 'Finds the backup you made today')
        + (disk ? `, and puts the container's disk on ${disk}.` : ', and puts the container\'s disk back on the storage it uses now.')
        + ' It prints both before it starts. This replaces the current container, so only continue once step 1 says the backup finished.',
      lines: [
        archive ? `ARCHIVE=${archive}` : `ARCHIVE=$(pvesm list ${backup} --content backup --vmid ${id} | awk 'NR>1{print $1}' | grep ${today} | sort | tail -n 1)`,
        disk ? `DISK=${disk}` : `DISK=$(pct config ${id} | sed -n 's/^rootfs: *\\([^:]*\\):.*/\\1/p')`,
        'echo "Backup: ${ARCHIVE:-none found, run step 1 again}   Storage: ${DISK:-not found, fill in the storage}"',
        `[ -n "$ARCHIVE" ] && [ -n "$DISK" ] && pct restore ${id} "$ARCHIVE" --unprivileged 0 --force --storage "$DISK"`,
      ],
    });
  }
  steps.push({
    title: 'Turn on ACLs for its disk',
    note: 'Keeps the disk exactly as it is and adds the option acl=1. Works for ZFS, LVM and directory storage.',
    lines: [`ROOTFS=$(pct config ${id} | sed -n 's/^rootfs: *//p')`,
      `case "$ROOTFS" in "") echo "Container ${id} not found";; *acl=*) echo "Already set: $ROOTFS";; *) pct set ${id} --rootfs "$ROOTFS,acl=1";; esac`],
  }, { title: 'Start it', lines: [`pct start ${id}`], note: 'Then use Test on it here, and Run now in Replication > SYSVOL replication.' });
  return steps;
}

/** Fill in the ID and storage, copy commands that work as they are. */
type ProxmoxFields = { id: string; backup: string; disk: string; archive: string };

function ProxmoxCommands({ kind: fixedKind, id: knownId = '', restore = true }: { kind?: 'lxc' | 'vm'; id?: string; restore?: boolean }) {
  const [kind, setKind] = useState(fixedKind || 'lxc');
  const [v, setV] = useState<ProxmoxFields>({ id: knownId, backup: 'local', disk: '', archive: '' });
  const set = (k: keyof ProxmoxFields) => (x: string) => setV((s) => ({ ...s, [k]: x.trim() }));
  const lxc = kind === 'lxc';
  const bad: Record<keyof ProxmoxFields, string | false | ''> = {
    id: v.id && !PX_ID.test(v.id) && 'A number such as 106',
    backup: !PX_STORAGE.test(v.backup) && 'A storage name such as local',
    disk: v.disk && !PX_STORAGE.test(v.disk) && 'A storage name such as local-lvm',
    archive: v.archive && !PX_ARCHIVE.test(v.archive) && 'A full path, or storage:backup/file',
  };
  const ready = v.id && !bad.id && (!lxc || (!bad.backup && !bad.disk && !bad.archive));
  const steps: CommandStep[] = lxc ? lxcSteps({
    id: ready ? v.id : '<CTID>', backup: ready ? v.backup : '<backup-storage>', disk: ready ? v.disk : '', archive: ready ? v.archive : '', restore,
  }) : [
    { title: 'Snapshot it first', where: 'Proxmox host', lines: [`qm snapshot ${ready ? v.id : '<VMID>'} before-samba-acl`], note: 'Only to undo a mount problem. Don\'t roll a DC back to it once it has run again; that breaks replication.' },
    { title: 'Check its file system', where: 'inside the VM', lines: ['findmnt -no SOURCE,FSTYPE,OPTIONS -T /var/lib/samba'], note: 'XFS and Btrfs always support ACLs, and so does ext4 unless noacl is listed. If noacl is listed, remove it from /etc/fstab, then do the next step.' },
    { title: 'Turn ACLs on without restarting', where: 'inside the VM', lines: ['mount -o remount,acl "$(findmnt -no TARGET -T /var/lib/samba)"'], note: 'On ZFS inside the VM, use this instead: zfs set acltype=posixacl xattr=sa <dataset>' },
  ];
  const hint = (k: keyof ProxmoxFields, text: string) => (bad[k] ? <span style={{ color: tokens.colorPaletteRedForeground1 }}>{bad[k]}</span> : text);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {!fixedKind && (
        <RadioGroup layout="horizontal" value={kind} onChange={(_, d) => setKind(d.value as 'lxc' | 'vm')}>
          <Radio value="lxc" label="LXC container" />
          <Radio value="vm" label="Virtual machine" />
        </RadioGroup>
      )}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12, alignItems: 'start' }}>
        <TextField label={lxc ? 'Container ID (CTID)' : 'VM ID (VMID)'} required value={v.id} onChange={set('id')} placeholder="106" hint={hint('id', 'The number next to its name in Proxmox')} />
        {lxc && <TextField label="Backup storage" value={v.backup} onChange={set('backup')} placeholder="local" hint={hint('backup', 'Where the backup goes. Usually local')} />}
        {lxc && restore && <TextField label="Disk storage (optional)" value={v.disk} onChange={set('disk')} placeholder="Same as now" hint={hint('disk', 'Where the container\'s disk lives, for example local-lvm. Leave empty to keep it where it is')} />}
        {lxc && restore && <TextField label="Backup file (optional)" value={v.archive} onChange={set('archive')} placeholder="Today's backup" hint={hint('archive', 'Leave empty to use the backup from step 1')} />}
      </div>
      {lxc && <Text size={200} style={{ color: tokens.colorNeutralForeground2 }}>Run these as root in the Proxmox host's shell (Datacenter &gt; your node &gt; Shell), one step at a time.</Text>}
      {!ready && <Info>{Object.entries(bad).some(([k, x]) => x && (lxc || k === 'id')) ? 'Correct the field marked in red to copy the commands.' : `Enter the ${lxc ? 'container' : 'VM'} ID to copy the commands.`}</Info>}
      {steps.map((s, i) => (
        <div key={s.title} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <Text weight="semibold">{i + 1}. {s.title}{s.where && <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}> · {s.where}</Text>}</Text>
          <CopyBlock lines={s.lines} disabled={!ready && s.where !== 'inside the VM'} />
          {s.note && <Text size={200} style={{ color: tokens.colorNeutralForeground2 }}>{s.note}</Text>}
        </div>
      ))}
    </div>
  );
}

/** Tailored fix for a server whose disk can't hold Samba's ACLs (from the server-side check). */
export function FsFix({ fs }: { fs: FsInfo | null | undefined }) {
  if (!fs?.fix) return null;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <Info intent="warning" title={`How to fix: ${fs.fix.kind === 'lxc' ? `Proxmox LXC container${fs.fix.id ? ` ${fs.fix.id}` : ''}` : fs.fix.kind === 'vm' ? 'virtual machine' : 'this server'}`}>
        {fs.summary}. Back it up first: the fix means restoring the {fs.fix.kind === 'lxc' ? 'container' : 'machine'} with ACLs
        {fs.fix.kind === 'lxc' && fs.privileged === false ? ' and privileged mode turned on' : ' turned on'}.
        {!!fs.problems?.length && <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>{fs.problems.map((p) => <li key={p}>{p}</li>)}</ul>}
      </Info>
      {fs.fix.kind !== 'other' && <ProxmoxCommands kind={fs.fix.kind} id={fs.fix.id} restore={fs.fix.steps.some((s) => /Restore it/.test(s.title))} />}
      {fs.fix.kind === 'other' && fs.fix.steps.map((s) => (
        <div key={s.title} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <Text weight="semibold">{s.title} <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>· {s.where}</Text></Text>
          {s.commands.length > 0 && <CopyBlock lines={s.commands} />}
          {s.note && <Text size={200} style={{ color: tokens.colorNeutralForeground2 }}>{s.note}</Text>}
        </div>
      ))}
    </div>
  );
}

/** Always-visible note in the add wizard: Proxmox guests need ACLs (and privileged mode for LXC). */
function ProxmoxNotes() {
  const [open, setOpen] = useState(false);
  const targets = useAsync(() => api.get<{ dcs: { host: string; name: string; ssh: boolean }[] }>('/api/replication/sysvol-repl/test-targets'), []);
  const [host, setHost] = useState('');
  const [testing, setTesting] = useState<{ host: string; name: string; n: number } | null>(null);
  const dcs = (targets.data?.dcs || []).filter((d) => d.ssh);
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">Proxmox VMs and LXC containers</Text>}
        description="Samba stores Windows ACLs on disk. Check this before using a Proxmox guest as a DC."
        action={<Button size="small" appearance="subtle" onClick={() => setOpen(!open)}>{open ? 'Hide' : 'Show the requirements and fixes'}</Button>} />
      <ErrorBar error={targets.error} />
      {dcs.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
            <div style={{ minWidth: 240 }}>
              <SelectField label="Test a domain controller you already have" value={host} onChange={(x) => { setHost(x); setTesting(null); }}
                options={dcs.map((d) => ({ value: d.host, label: `${d.name} (${d.host})` }))} />
            </div>
            <Button appearance="primary" icon={<ShieldKeyholeRegular />} disabled={!host} onClick={() => { const d = dcs.find((x) => x.host === host); if (d) setTesting({ host: d.host, name: d.name, n: Date.now() }); }}>Test it</Button>
          </div>
          <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Checks the disk and Samba for real, using temporary files that are removed again. Nothing else on the DC changes.</Text>
          {testing && <DcTest key={testing.n} host={testing.host} name={testing.name} />}
        </div>
      )}
      {open && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <Text>
            A Samba DC needs <b>POSIX ACLs</b> and <b>security.* extended attributes</b> on the disk holding /var/lib/samba.
            Without them, joining works but SYSVOL permissions can't be set ("Your filesystem or build does not support posix ACLs").
            Check the server (below) tests this before anything is changed.
          </Text>
          <Info intent="warning" title="Back up first">
            The fix for an existing guest is to back it up, then restore it with ACLs set up (and, for LXC, privileged mode turned on).
            Keep the backup until the DC works.
          </Info>
          <ProxmoxCommands />
        </div>
      )}
    </Card>
  );
}

/** Remove a DC from the domain: read-only checks, typed confirmation, then a background job. */
interface RemovePreflight {
  ok: boolean;
  checks: CheckItem[];
  facts: { mode: 'demote' | 'dead' | 'forget'; name: string; forget?: { dc_id?: number } };
}

export function RemoveDcDialog({ dc, onClose, onDone }: { dc: { id: number; name: string; host: string }; onClose: () => void; onDone?: (job: Partial<Job>) => void }) {
  const [pre, setPre] = useState<RemovePreflight | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [clean, setClean] = useState(true);
  const [force, setForce] = useState(false);
  const [typed, setTyped] = useState('');
  const [jobId, setJobId] = useState<string | null>(null);
  const [log, setLog] = useState<CheckItem | null>(null);
  const [showLog, setShowLog] = useState(true);
  const [forgot, setForgot] = useState(false);
  const { job, log: liveLog } = useJob(jobId);
  const { notify, confirm } = useUi();
  const forget = async () => {
    if (!(await confirm({ title: `Remove ${dc.name} from the console`,
      message: `Deletes ${dc.name} (${dc.host}) from Settings > Domain controllers. Active Directory isn't changed: if it's still a DC somewhere, it stays one.` }))) return;
    try { await api.post('/api/replication/remove-dc/forget', { dc_id: dc.id }); setForgot(true); onDone?.({ state: 'done' }); } catch (e) { notify.error(e); }
  };
  const check = async (c = clean) => {
    setPre(null); setErr(null);
    try { setPre(await api.post<RemovePreflight>('/api/replication/remove-dc/preflight', { host: dc.host, clean_server: c })); } catch (e) { setErr(e); }
  };
  useEffect(() => { check(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (job && job.state !== 'running') onDone?.(job); }, [job?.state]); // eslint-disable-line react-hooks/exhaustive-deps
  const start = async () => {
    try { setJobId((await api.post<{ job: string }>('/api/replication/remove-dc/start', { host: dc.host, clean_server: clean, force, confirm: typed })).job); } catch (e) { notify.error(e); }
  };
  const f = pre?.facts;
  const running = job?.state === 'running';
  return (
    <SimpleDialog open wide title={`Remove ${dc.name} from the domain`} onClose={() => { if (!running) onClose(); }}
      actions={jobId || forgot ? <Button disabled={running} onClick={onClose}>{running ? 'Working…' : 'Close'}</Button> : f?.mode === 'forget' ? (
        <>
          <Button appearance="primary" disabled={!f.forget?.dc_id} onClick={forget}>Remove from the console only</Button>
          <Button onClick={onClose}>Cancel</Button>
        </>
      ) : (
        <>
          {(() => {
            const ready = pre?.ok && typed.trim().toLowerCase() === (f?.name || '').toLowerCase();
            return <Button appearance="primary" style={ready ? { background: tokens.colorPaletteRedBackground3 } : undefined}
              disabled={!ready} onClick={start}>Remove {f?.name || dc.name}</Button>;
          })()}
          <Button onClick={onClose}>Cancel</Button>
        </>
      )}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {jobId ? (
          <>
            {job?.state === 'done' && <Info intent={job.steps.some((s) => s.state === 'warn') ? 'warning' : 'success'} title={`${job.result?.name} has been removed`}>
              The remaining DCs no longer replicate with it. Its computer account, DNS records and console entry are gone.</Info>}
            {job?.state === 'failed' && <Info intent="error" title="The removal stopped">{job.error}</Info>}
            {job ? <CheckList items={job.steps} onLog={setLog} /> : <Loading label="Starting…" />}
            <div><Button size="small" icon={<WindowConsoleRegular />} onClick={() => setShowLog(!showLog)}>{showLog ? 'Hide live log' : 'Show live log'}</Button></div>
            {showLog && <LiveLog log={liveLog} running={running} height={300} />}
          </>
        ) : forgot ? (
          <Info intent="success" title={`${dc.name} was removed from the console`}>Active Directory wasn't changed.</Info>
        ) : (
          <>
            <ErrorBar error={err} />
            {!pre && !err && <Loading label="Checking roles, replication partners and access…" />}
            {pre && f && (
              <>
                <Text>{f.mode === 'forget' ? 'This DC can\'t be demoted from here.'
                  : `Nothing has been changed yet. ${f.mode === 'demote' ? `${f.name} is online, so it's demoted on the server itself.` : `${f.name} doesn't answer, so it's removed as a dead DC.`}`}</Text>
                <CheckList items={pre.checks} />
                {f.mode === 'demote' && (
                  <>
                    <Checkbox checked={clean} onChange={(_, d) => { setClean(!!d.checked); }}
                      label="Afterwards, delete the server's Samba AD database and configuration, so it can be reused or joined again (recommended: the stale copy holds password hashes)" />
                    <Checkbox checked={force} onChange={(_, d) => setForce(!!d.checked)}
                      label={`Remove it even if it can't hand over its changes (stops ${f.name} and removes it as a dead DC; changes made only on it are lost). Only needed if a normal removal fails.`} />
                  </>
                )}
                {pre.ok && (
                  <TextField label={`Type ${f.name} to confirm`} value={typed} onChange={setTyped} />
                )}
              </>
            )}
          </>
        )}
      </div>
      {log && <StepOutput jobId={jobId} step={log} onClose={() => setLog(null)} />}
    </SimpleDialog>
  );
}

const EMPTY: AddDcForm = { host: '', port: '22', username: 'root', auth: 'password', password: '', private_key: '', passphrase: '', sudo: false,
  via: '', site: '', dns_forwarder: '', install_packages: true, sysvol_replication: true };

interface AddDcForm {
  host: string; port: string; username: string; auth: string; password: string; private_key: string; passphrase: string;
  sudo: boolean; via: string; site: string; dns_forwarder: string; install_packages: boolean; sysvol_replication: boolean;
}

export function AddDomainController() {
  const opts = useAsync(() => api.get<{ via: string; via_site?: string; sites: string[]; join_as?: string }>('/api/replication/new-dc/options'), []);
  const jobsQ = useAsync(() => api.get<{ jobs: Job[] }>('/api/replication/new-dc/jobs'), []);
  const [v, setV] = useState<AddDcForm>(EMPTY);
  const [pre, setPre] = useState<ServerPreflight | null>(null);
  const [checking, setChecking] = useState(false);
  const [keyOk, setKeyOk] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [log, setLog] = useState<CheckItem | null>(null);
  const [showLog, setShowLog] = useState(true);
  const [docker, setDocker] = useState(false);
  const [box, setBox] = useState<PreparedDc | null>(null); // the container to use instead of a server
  const useBox = (p: PreparedDc | null) => { setBox(p); setPre(null); setKeyOk(false); };
  const [connecting, setConnecting] = useState<string | null>(null); // host to connect to without installing anything
  const { me } = useAuth();
  const canConnect = (me.permissions || []).includes('settings.manage');
  const { job, log: liveLog } = useJob(jobId);
  const { notify, confirm } = useUi();
  const navigate = useNavigate();
  const set = <K extends keyof AddDcForm>(k: K) => (x: AddDcForm[K]) => { setV({ ...v, [k]: x }); setPre(null); setKeyOk(false); };

  useEffect(() => { // resume a running add job after a page reload
    const running = (jobsQ.data?.jobs || []).find((j) => j.state === 'running' && (j.kind || 'add') === 'add');
    if (running && !jobId) setJobId(running.id);
  }, [jobsQ.data]); // eslint-disable-line react-hooks/exhaustive-deps

  const o = opts.data;
  const body = () => ({ ...v, port: Number(v.port) || 22, via: v.via || o?.via || '', site: v.site || '', ...(docker ? { host: box?.host || '', prepared: box?.prepared || '' } : {}) });

  const check = async () => {
    setChecking(true); setPre(null); setKeyOk(false);
    try { const r = await api.post<ServerPreflight>('/api/replication/new-dc/preflight', body()); setPre(r); setKeyOk(!!r.known_key); } catch (e) { notify.error(e); } finally { setChecking(false); }
  };
  const start = async () => {
    if (!pre) return;
    const f = pre.facts;
    if (!(await confirm({ title: `Add ${f.name} as a domain controller`,
      message: `${docker ? box?.container : v.host} will be joined to ${f.domain} as domain controller ${f.name} (${f.new_fqdn}) in site ${f.site}, through ${f.via}, signed in as ${o?.join_as}.\n\n`
        + 'Its smb.conf, krb5.conf and resolv.conf are backed up and replaced, and the file-server services are replaced by the AD DC service. '
        + 'Once joined, it holds a full copy of the directory, including password hashes.' }))) return;
    try {
      const r = await api.post<{ job: string }>('/api/replication/new-dc/start', { ...body(), host_key: pre.host_key });
      setJobId(r.job);
    } catch (e) { notify.error(e); }
  };

  if (jobId) {
    const done = job && job.state !== 'running';
    return (
      <Page title="Add a domain controller" description={job?.title || 'Starting…'}
        commands={[
          done && { label: 'Add another', icon: <ServerRegular />, onClick: () => { setJobId(null); setPre(null); setV(EMPTY); setBox(null); jobsQ.reload(); } },
          { label: showLog ? 'Hide live log' : 'Show live log', icon: <WindowConsoleRegular />, onClick: () => setShowLog(!showLog) },
        ]}>
        {!job && <Loading label="Starting…" />}
        {job && job.state === 'running' && <Info title="Setting up the new domain controller…">You can leave this page; the setup continues on the server and you can come back to it here.</Info>}
        {job && job.state === 'done' && (
          <Info intent={job.steps.some((s) => s.state === 'warn') ? 'warning' : 'success'} title={`${job.result?.name} is now a domain controller`}>
            It replicates with the other DCs on its own from now on. Check that changes reach it in Replication &gt; Status (Test replication), and that its Group Policy files match in Group Policy &gt; SYSVOL consistency.
            {job.steps.some((s) => s.state === 'warn') && ' Some steps finished with a warning; read them below.'}
            <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
              <Button size="small" appearance="primary" onClick={() => navigate('/replication/status')}>Open replication status</Button>
              <Button size="small" onClick={() => navigate('/gpo/sysvol')}>SYSVOL consistency</Button>
            </div>
          </Info>
        )}
        {job && job.state === 'failed' && <Info intent="error" title="The setup stopped">{job.error}</Info>}
        {job && (
          <div style={{ display: 'grid', gridTemplateColumns: showLog ? 'minmax(280px, 2fr) minmax(360px, 3fr)' : '1fr', gap: 16, alignItems: 'start' }}>
            <Card><CheckList items={job.steps} onLog={setLog} /></Card>
            {showLog && <Card><LiveLog log={liveLog} running={job.state === 'running'} height={520} /></Card>}
          </div>
        )}
        {log && <StepOutput jobId={jobId} step={log} onClose={() => setLog(null)} />}
      </Page>
    );
  }

  const fails = (pre?.checks || []).filter((c) => c.state === 'fail').length;
  return (
    <Page title="Add a domain controller"
      description="Turns a Linux server, or a Docker container, into an additional Samba domain controller of this domain. The console does the one-time setup over SSH; from then on the new DC replicates with the others by itself.">
      <ErrorBar error={opts.error} />
      <WhereChoice docker={docker} onChange={(d) => { setDocker(d); setPre(null); setKeyOk(false); }} />
      {o && !docker && (
        <Info title="What you need">
          A fresh Debian or Ubuntu server (or any Linux with Samba AD DC installed) that the console can reach over SSH as root or with passwordless sudo,
          with a host name that will become the DC's name. It must be able to reach your DCs on ports 53, 88, 135, 389, 445 and 49152-65535.
          The join runs as <b>{o.join_as || 'nobody (sign in with an AD admin account)'}</b>, which must be a Domain Admin.
        </Info>
      )}
      {canConnect && (
        <Info title="Is it already a domain controller?">
          Then don't set it up again. <Button size="small" onClick={() => setConnecting('')}>Connect an existing DC</Button> adds it to the console without installing or changing anything on it.
        </Info>
      )}
      {connecting !== null && <ConnectDcDialog initialHost={connecting} onClose={() => setConnecting(null)}
        onConnected={(d) => { setConnecting(null); notify.success(`${d.name} connected`); navigate('/dcs'); }} />}
      {docker && <Card><CardHeader header={<Text weight="semibold">1. The container</Text>} /><DockerServer value={box} onReady={useBox} /></Card>}
      {!docker && <><ProxmoxNotes />
      <Card>
        <CardHeader header={<Text weight="semibold">1. The server</Text>} />
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 12 }}>
          <TextField label="Server (name or IP the console can reach)" required value={v.host} onChange={set('host')} placeholder="dc3.example.com or 10.0.0.13" />
          <TextField label="SSH port" value={v.port} onChange={set('port')} />
          <TextField label="SSH user" value={v.username} onChange={set('username')} />
        </div>
        <RadioGroup layout="horizontal" value={v.auth} onChange={(_, d) => set('auth')(d.value)}>
          <Radio value="password" label="Password" />
          <Radio value="key" label="Private key" />
        </RadioGroup>
        {v.auth === 'password'
          ? <div style={{ maxWidth: 360 }}><TextField label="SSH password" type="password" value={v.password} onChange={set('password')} autoComplete="new-password" /></div>
          : (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
              <Field label="Private key (OpenSSH format)"><Textarea rows={4} value={v.private_key} onChange={(e) => set('private_key')(e.target.value)} style={{ fontFamily: 'monospace' }} /></Field>
              <TextField label="Key passphrase (if any)" type="password" value={v.passphrase} onChange={set('passphrase')} />
            </div>
          )}
        <Checkbox label="Run commands with sudo (the user isn't root)" checked={v.sudo} onChange={(_, d) => set('sudo')(!!d.checked)} />
      </Card></>}
      {(!docker || box) && <><Card>
        <CardHeader header={<Text weight="semibold">2. How it joins</Text>} />
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
          <TextField label="Join through this DC" value={v.via} onChange={set('via')} placeholder={o?.via} hint="It gets the first copy of the directory from here" />
          <SelectField label="Site" value={v.site} onChange={set('site')}
            options={[{ value: '', label: `Same as the join DC (${o?.via_site || 'default'})` }, ...(o?.sites || []).map((s) => ({ value: s, label: s }))]} />
          <TextField label="DNS forwarder" value={v.dns_forwarder} onChange={set('dns_forwarder')} placeholder="The server's current DNS server"
            hint="Where its DNS sends names outside the domain" />
        </div>
        {!docker && <Checkbox label="Install Samba if it's missing (Debian / Ubuntu, with apt)" checked={v.install_packages} onChange={(_, d) => set('install_packages')(!!d.checked)} />}
        <Checkbox label="Set up SYSVOL replication on it (pulls Group Policy files from the PDC emulator on its own schedule)" checked={v.sysvol_replication} onChange={(_, d) => set('sysvol_replication')(!!d.checked)} />
      </Card>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button appearance={pre?.ok ? 'secondary' : 'primary'} icon={checking ? <Spinner size="extra-tiny" /> : <ShieldKeyholeRegular />} disabled={(docker ? !box : !v.host) || checking} onClick={check}>
          {checking ? 'Checking…' : pre ? 'Check again' : docker ? 'Check the container' : 'Check the server'}</Button>
        {pre?.ok && <Button appearance="primary" icon={<ServerRegular />} disabled={!keyOk} onClick={start}>Add as a domain controller</Button>}
      </div></>}
      {pre && (
        <Card>
          <CardHeader header={<Text weight="semibold">3. Checks {pre.ok ? 'passed' : `· ${fails} problem${fails === 1 ? '' : 's'} to fix first`}</Text>}
            description="Nothing has been changed on the server yet." />
          <CheckList items={pre.checks} />
          {pre.facts?.existing_dc && canConnect && <div><Button appearance="primary" onClick={() => setConnecting(v.host)}>Connect to it instead</Button></div>}
          {pre.facts?.fs?.fix && <FsFix fs={pre.facts.fs} />}
          {pre.ok && !pre.known_key && (
            <div style={{ borderTop: `1px solid ${tokens.colorNeutralStroke2}`, paddingTop: 10 }}>
              <Text>SSH host key of {docker ? box?.container : v.host}: <code>{pre.fingerprint}</code></Text>
              <Checkbox checked={keyOk} onChange={(_, d) => setKeyOk(!!d.checked)}
                label={docker ? `This is the container's key (compare with 'docker logs ${box?.container}' on its host). The console pins it.` : "This is the server's key (compare with 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' on the server). The console pins it."} />
            </div>
          )}
        </Card>
      )}
      {(jobsQ.data?.jobs || []).length > 0 && (
        <Card>
          <CardHeader header={<Text weight="semibold">Recent</Text>} />
          <DataTable compact rows={jobsQ.data?.jobs} getKey={(j) => j.id}
            columns={[
              { key: 'title', label: 'Setup' },
              { key: 'state', label: 'Result', render: (j) => <Badge appearance="tint" color={j.state === 'done' ? 'success' : j.state === 'failed' ? 'danger' : 'informative'}>{j.state}</Badge> },
              { key: 'created', label: 'Started', render: (j) => fmtTs(j.created, false) },
              { key: 'x', label: '', render: (j) => <Button size="small" onClick={() => setJobId(j.id)}>Show</Button> },
            ]} />
        </Card>
      )}
    </Page>
  );
}
