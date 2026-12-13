import React, { useEffect, useState } from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { Badge, Button, Card, CardHeader, Checkbox, Spinner, Switch, Tab, TabList, Text, Tooltip, tokens } from '@fluentui/react-components';
import { ArrowSyncRegular, PlayRegular, EditRegular, BranchForkRegular, BeakerRegular, ChevronDownRegular, ChevronRightRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { ErrText, DataTable, ErrorBar, Info, KeyValues, Loading, Mono, Page, SelectField, SimpleDialog, TextField, useAsync, useUi } from '../components/common.tsx';
import { fmtDate, fmtTs } from '../util.ts';
import { errorText } from '../components/common.tsx';
import type { DcConfig } from '../types.ts';
import { AddDomainController, SysvolReplication } from './ReplicationSetup.tsx';

// ------------------------------------------------------------------ API shapes
/** One partition replicated over one path (destination <- source). */
interface ReplLink {
  destination: string;
  destination_host?: string;
  source: string;
  source_host?: string;
  source_dns?: string;
  source_site?: string;
  partition: string;
  health: string;
  reason: string;
  advice?: string | null;
  last_success?: string | null;
  last_attempt?: string | null;
  delta_seconds?: number | null;
  result: number;
  result_text: string;
  consecutive_failures?: number;
}

/** A replication path with all its partitions; the worst one decides its health. */
interface Pair {
  destination: string;
  source: string;
  source_site: string;
  destination_site: string;
  source_host: string;
  health: string;
  reason: string;
  advice: string | null;
  partitions: ReplLink[];
  newest_success: string | null;
  ok_partitions: number;
}

interface StatusDc {
  dc: string;
  host: string;
  configured: boolean;
  dc_id: number | null;
  ssh: boolean;
  ok: boolean;
  error?: string | null;
}

interface ReplStatus {
  verdict: { state: 'success' | 'warning' | 'error' | 'info'; headline: string };
  problems: { severity: string; title: string; detail: string; advice?: string | null }[];
  pairs: Pair[];
  dcs: StatusDc[];
  links: ReplLink[];
  summary: { dcs: number; reachable: number; paths: number; paths_ok: number; largest_delta_seconds: number };
  checked: string;
}

function ago(sec: number | null | undefined) {
  if (sec === null || sec === undefined) return 'Never';
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.round(sec / 60)} min ago`;
  if (sec < 86400) return `${Math.round(sec / 3600)} h ago`;
  return `${Math.round(sec / 86400)} days ago`;
}

function partitionName(dn: string) {
  const l = dn.toLowerCase();
  if (l.startsWith('cn=schema,')) return 'Schema';
  if (l.startsWith('cn=configuration,')) return 'Configuration';
  if (l.startsWith('dc=domaindnszones,')) return 'DomainDnsZones';
  if (l.startsWith('dc=forestdnszones,')) return 'ForestDnsZones';
  return `Domain (${dn.split(',').map((p) => p.replace(/^DC=/i, '')).join('.')})`;
}

function Tile({ label, value, intent }: { label: string; value: React.ReactNode; intent?: 'bad' | 'warn' }) {
  const color = intent === 'bad' ? tokens.colorPaletteRedForeground1 : intent === 'warn' ? tokens.colorPaletteMarigoldForeground1 : undefined;
  return (
    <Card style={{ minWidth: 170, flex: '1 1 170px' }}>
      <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>{label}</Text>
      <Text size={700} weight="semibold" style={{ color }}>{value}</Text>
    </Card>
  );
}

// ------------------------------------------------------------------ status
const HEALTH: Record<string, { label: string; color: 'success' | 'informative' | 'warning' | 'danger' }> = {
  ok: { label: 'Healthy', color: 'success' },
  pending: { label: 'Not yet replicated', color: 'informative' },
  slow: { label: 'Behind', color: 'warning' },
  stale: { label: 'Stale', color: 'danger' },
  unknown: { label: 'Unknown', color: 'warning' },
  failing: { label: 'Failing', color: 'danger' },
};
const HealthBadge = ({ h }: { h: string }) => <Badge appearance="tint" color={(HEALTH[h] || {}).color || 'informative'}>{(HEALTH[h] || {}).label || h}</Badge>;

function useAutoRefresh(reload: () => void, on: boolean, seconds = 60) {
  useEffect(() => {
    if (!on) return undefined;
    const t = setInterval(reload, seconds * 1000);
    return () => clearInterval(t);
  }, [on, reload, seconds]);
}

function PairDetails({ pair, dcInfo, onReplicate, busy }: {
  pair: Pair; dcInfo: Record<string, StatusDc>; onReplicate: (l: ReplLink) => void; busy: string | null;
}) {
  const dest = dcInfo[pair.destination];
  return (
    <div style={{ padding: '4px 0 12px 32px', display: 'flex', flexDirection: 'column', gap: 8 }}>
      {pair.advice && <Info intent="warning" title="What to check">{pair.advice}</Info>}
      <DataTable compact rows={pair.partitions} getKey={(r) => r.partition}
        columns={[
          { key: 'partition', label: 'Partition', render: (r) => <Tooltip content={r.partition} relationship="label"><span>{partitionName(r.partition)}</span></Tooltip> },
          { key: 'health', label: 'Status', render: (r) => <HealthBadge h={r.health} /> },
          { key: 'delta_seconds', label: 'Last success', render: (r) => (r.last_success ? <Tooltip content={fmtDate(r.last_success)} relationship="label"><span>{ago(r.delta_seconds)}</span></Tooltip> : 'Never') },
          { key: 'last_attempt', label: 'Last attempt', render: (r) => fmtDate(r.last_attempt) || '—' },
          { key: 'result', label: 'Last result', render: (r) => (r.result ? <Tooltip content={`Error ${r.result} (0x${r.result.toString(16).toUpperCase()})`} relationship="label"><span style={{ color: tokens.colorPaletteRedForeground1 }}>{r.result_text}</span></Tooltip> : 'Success') },
          { key: 'x', label: '', render: (r) => (
            <Tooltip relationship="label" content={dest?.ssh ? `Pull ${partitionName(r.partition)} from ${r.source} now`
              : dest && !dest.configured ? `No console entry is for ${dest.host}. Add it, or set an existing entry's host to this name or its IP address (Settings > Domain controllers).`
                : 'Needs SSH to the destination DC (Settings > Domain controllers)'}>
              <Button size="small" icon={<PlayRegular />} disabled={!dest?.ssh || !!busy} onClick={() => onReplicate(r)}>Replicate now</Button>
            </Tooltip>
          ) },
        ]} />
    </div>
  );
}

interface TestResult {
  running?: false;
  ok: boolean;
  source: string;
  canary: string;
  results: { dc: string; host: string; seconds: number | null; error?: string | null }[];
}

function ReplicationTest({ onDone }: { onDone?: () => void }) {
  const [state, setState] = useState<TestResult | { running: true } | null>(null);
  const { notify } = useUi();
  const run = async () => {
    setState({ running: true });
    try { const r = await api.post<TestResult>('/api/replication/test'); setState(r); onDone?.(); } catch (e) { setState(null); notify.error(e); }
  };
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">End-to-end test</Text>}
        description="Writes a timestamp to a small canary object on the DC you're connected to, then times how long it takes to appear on every other DC."
        action={<Button appearance="primary" icon={<BeakerRegular />} disabled={state?.running} onClick={run} style={{ whiteSpace: 'nowrap', minWidth: 'max-content' }}>{state?.running ? 'Testing… (up to 2 min)' : 'Test replication'}</Button>} />
      {state && !state.running && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <Text>{state.ok ? '✅' : '⚠️'} Change made on <b>{state.source}</b>:</Text>
          {state.results.length === 0 && <Text>There are no other domain controllers to replicate to.</Text>}
          {state.results.map((r) => (
            <div key={r.host} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', paddingLeft: 24 }}>
              <span style={{ minWidth: 140 }}>→ {r.dc}</span>
              {r.seconds !== null ? <Badge appearance="tint" color={r.seconds > 60 ? 'warning' : 'success'}>arrived after {r.seconds} s</Badge>
                : <ErrText>{r.error}</ErrText>}
            </div>
          ))}
          <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Canary object: {state.canary} (safe to delete; it's recreated when needed)</Text>
        </div>
      )}
    </Card>
  );
}

function Matrix({ pairs, dcs }: { pairs: Pair[]; dcs: StatusDc[] }) {
  const names = dcs.map((d) => d.dc);
  const cell = (dest: string, src: string) => pairs.find((p) => p.destination === dest && p.source === src);
  return (
    <div style={{ overflowX: 'auto' }}>
      <table style={{ borderCollapse: 'collapse', fontSize: 13 }}>
        <thead>
          <tr>
            <th style={{ textAlign: 'left', padding: '6px 10px', color: tokens.colorNeutralForeground3, fontWeight: 400 }}>receives from →</th>
            {names.map((n) => <th key={n} style={{ padding: '6px 10px' }}>{n}</th>)}
          </tr>
        </thead>
        <tbody>
          {names.map((dest) => (
            <tr key={dest} style={{ borderTop: `1px solid ${tokens.colorNeutralStroke2}` }}>
              <th style={{ textAlign: 'left', padding: '6px 10px' }}>{dest}</th>
              {names.map((src) => {
                if (src === dest) return <td key={src} style={{ padding: '6px 10px', color: tokens.colorNeutralForeground4, textAlign: 'center' }}>—</td>;
                const p = cell(dest, src);
                return (
                  <td key={src} style={{ padding: '6px 10px', textAlign: 'center' }}>
                    {p ? <Tooltip relationship="label" content={`${p.reason} · last success ${p.newest_success ? fmtDate(p.newest_success) : 'never'}`}><span><HealthBadge h={p.health} /></span></Tooltip>
                      : <Tooltip relationship="label" content="No direct replication connection (changes arrive through another DC)"><span style={{ color: tokens.colorNeutralForeground4 }}>indirect</span></Tooltip>}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Status() {
  const { data, loading, error, reload } = useAsync(() => api.get<ReplStatus>('/api/replication/status'), []);
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const [auto, setAuto] = useState(false);
  const [view, setView] = useState('paths');
  const [busy, setBusy] = useState<string | null>(null);
  const { notify } = useUi();
  useAutoRefresh(reload, auto);
  const dcInfo = Object.fromEntries((data?.dcs || []).map((d) => [d.dc, d]));
  const replicate = async (l: ReplLink) => {
    const dest = dcInfo[l.destination];
    setBusy(`${l.destination}|${l.source}|${l.partition}`);
    try {
      const r = await api.post<{ output: string }>('/api/replication/replicate', { dc_id: dest.dc_id, dest_host: dest.host, source_host: l.source_host || l.source_dns, partition: l.partition });
      notify.success(`Replicated ${l.source} → ${l.destination}`, r.output.slice(-300));
      reload();
    } catch (e) { notify.error(e); } finally { setBusy(null); }
  };
  const s = data?.summary;
  const v = data?.verdict;
  return (
    <Page title="Replication status" description="Whether every domain controller is receiving changes from its partners. Read live from each DC over LDAP, signed in as you."
      commands={[
        { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload },
        { render: <Switch label="Auto-refresh every minute" checked={auto} onChange={(_, d) => setAuto(!!d.checked)} /> },
      ]}>
      <ErrorBar error={error} />
      {loading && !data && <Loading label="Asking every domain controller…" />}
      {v && data && (
        <Info intent={v.state} title={v.headline}>
          {data.problems.length > 0 && (
            <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
              {data.problems.map((p, i) => (
                <li key={i} style={{ marginBottom: 4 }}>
                  <b>{p.title}.</b> {p.detail}{p.advice && <div style={{ color: tokens.colorNeutralForeground2 }}>→ {p.advice}</div>}
                </li>
              ))}
            </ul>
          )}
          <div style={{ fontSize: 12, marginTop: 4, color: tokens.colorNeutralForeground3 }}>Checked {fmtDate(data.checked)}</div>
        </Info>
      )}
      {s && (
        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
          <Tile label="Domain controllers reachable" value={`${s.reachable} / ${s.dcs}`} intent={s.reachable < s.dcs ? 'bad' : undefined} />
          <Tile label="Replication paths healthy" value={`${s.paths_ok} / ${s.paths}`} intent={s.paths_ok < s.paths ? 'bad' : undefined} />
          <Tile label="Oldest successful sync" value={ago(s.largest_delta_seconds)} intent={s.largest_delta_seconds > 3 * 3600 ? 'warn' : undefined} />
        </div>
      )}
      {data && data.dcs.length > 1 && <ReplicationTest onDone={reload} />}
      {data && data.pairs.length > 0 && (
        <>
          <TabList selectedValue={view} onTabSelect={(_, d) => setView(String(d.value))}>
            <Tab value="paths">Replication paths</Tab>
            <Tab value="matrix">Matrix</Tab>
          </TabList>
          {view === 'matrix' ? <Matrix pairs={data.pairs} dcs={data.dcs} /> : (
            <div>
              <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>
                Each row is one direction: the first DC pulls changes from the second. Every path carries several partitions (domain, configuration, schema, DNS). Expand a row to see them.
              </Text>
              <div style={{ border: `1px solid ${tokens.colorNeutralStroke2}`, borderRadius: 4, marginTop: 8, overflowX: 'auto' }}>
                {data.pairs.map((p) => {
                  const key = `${p.destination}|${p.source}`;
                  return (
                    <div key={key} style={{ borderBottom: `1px solid ${tokens.colorNeutralStroke2}` }}>
                      <div onClick={() => setOpen({ ...open, [key]: !open[key] })}
                        style={{ display: 'grid', gridTemplateColumns: '24px minmax(220px, 2fr) 130px minmax(140px, 1fr) minmax(160px, 2fr)', minWidth: 720, gap: 12, alignItems: 'center', padding: '10px 12px', cursor: 'pointer' }}>
                        {open[key] ? <ChevronDownRegular /> : <ChevronRightRegular />}
                        <span><b>{p.destination}</b> <span style={{ color: tokens.colorNeutralForeground3 }}>← receives from ←</span> <b>{p.source}</b>
                          {p.source_site && p.source_site !== p.destination_site && <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}> (site {p.source_site})</Text>}</span>
                        <HealthBadge h={p.health} />
                        <span>{p.health === 'unknown' ? 'Unknown' : p.newest_success ? `Last sync ${ago(Math.round((Date.now() - new Date(p.newest_success).getTime()) / 1000))}` : 'Not synced yet'}</span>
                        <span style={{ color: p.health === 'ok' || p.health === 'pending' ? tokens.colorNeutralForeground3 : tokens.colorPaletteRedForeground1 }}>
                          {p.health === 'unknown' ? p.reason : <>{p.ok_partitions}/{p.partitions.length} partitions OK{p.health !== 'ok' && ` · ${p.reason}`}</>}
                        </span>
                      </div>
                      {open[key] && <PairDetails pair={p} dcInfo={dcInfo} onReplicate={replicate} busy={busy} />}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </>
      )}
    </Page>
  );
}

// ------------------------------------------------------------------ topology & settings
interface SiteLink {
  dn: string;
  name: string;
  transport: string;
  sites: string[];
  cost: number;
  interval: number;
  change_notification: boolean;
  description: string;
}

interface Connection {
  dn: string;
  from: string;
  from_site?: string;
  transport: string;
  auto_generated: boolean;
  enabled: boolean;
}

interface TopoDc {
  ntds_dn: string;
  name: string;
  host: string;
  site: string;
  configured: boolean;
  dc_id: number | null;
  ssh: boolean;
  flags: Record<'IS_GC' | 'DISABLE_INBOUND_REPL' | 'DISABLE_OUTBOUND_REPL', boolean>;
  connections: Connection[];
}

interface TopologyData {
  site_links: SiteLink[];
  sites: { dn: string; name: string; subnets: string[]; istg?: string }[];
  dcs: TopoDc[];
}

function SiteLinkDialog({ link, onClose, onSaved }: { link: SiteLink; onClose: () => void; onSaved: () => void }) {
  const [v, setV] = useState<{ cost: number | string; interval: number | string; change_notification: boolean; description: string }>({ cost: link.cost, interval: link.interval, change_notification: link.change_notification, description: link.description });
  const { notify } = useUi();
  const save = async () => {
    try { await api.post('/api/replication/site-link', { dn: link.dn, ...v, cost: +v.cost, interval: +v.interval }); notify.success('Site link saved'); onSaved(); onClose(); } catch (e) { notify.error(e); }
  };
  return (
    <SimpleDialog open title={`Site link ${link.name}`} onClose={onClose} actions={<><Button appearance="primary" onClick={save}>Save</Button><Button onClick={onClose}>Cancel</Button></>}>
      <Text size={200}>Sites: {link.sites.join(', ')}</Text>
      <TextField label="Cost" type="number" value={v.cost} onChange={(x) => setV({ ...v, cost: x })} hint="Lower cost = preferred path (1–32767)" />
      <TextField label="Replicate every (minutes)" type="number" value={v.interval} onChange={(x) => setV({ ...v, interval: x })} hint="15–10080, in steps of 15" />
      <Checkbox label="Change notification (replicate between sites as soon as something changes, like within a site)" checked={v.change_notification} onChange={(_, d) => setV({ ...v, change_notification: !!d.checked })} />
      <TextField label="Description" value={v.description} onChange={(x) => setV({ ...v, description: x })} />
    </SimpleDialog>
  );
}

function Topology() {
  const { data, loading, error, reload } = useAsync(() => api.get<TopologyData>('/api/replication/topology'), []);
  const [edit, setEdit] = useState<SiteLink | null>(null);
  const { notify, confirm } = useUi();
  const setFlag = async (dc: TopoDc, flag: keyof TopoDc['flags'], on: boolean) => {
    const warnings: Record<keyof TopoDc['flags'], string> = {
      DISABLE_INBOUND_REPL: `${dc.name} will stop receiving changes from other DCs until you turn this off again.`,
      DISABLE_OUTBOUND_REPL: `Other DCs will stop receiving changes from ${dc.name} until you turn this off again.`,
      IS_GC: on ? `${dc.name} will start hosting a partial copy of every domain in the forest.` : `${dc.name} will stop being a global catalog. Make sure another GC is available for logons and universal group lookups.`,
    };
    const warn = warnings[flag];
    if (!(await confirm({ title: 'Change replication option', message: warn, danger: flag !== 'IS_GC' || !on }))) return;
    try { await api.post('/api/replication/dc-options', { ntds_dn: dc.ntds_dn, flags: { [flag]: on } }); notify.success('Saved'); reload(); } catch (e) { notify.error(e); }
  };
  const setConn = async (c: Connection, on: boolean) => {
    if (!on && !(await confirm({ title: 'Disable connection', message: `Stop replicating from ${c.from} over this connection?${c.auto_generated ? ' This connection is managed by the KCC, which may re-enable or replace it.' : ''}` }))) return;
    try { await api.post('/api/replication/connection', { dn: c.dn, enabled: on }); reload(); } catch (e) { notify.error(e); }
  };
  const [running, setRunning] = useState<Record<string, 'kcc' | 'option' | undefined>>({});
  const [kccResult, setKccResult] = useState<{ dc: string; ok: boolean; output: string } | null>(null);
  const kcc = async (dc: TopoDc) => {
    setRunning((r) => ({ ...r, [dc.ntds_dn]: 'kcc' }));
    notify.info(`Running the KCC on ${dc.name}…`, 'This recalculates its replication connections and can take up to a minute.');
    try {
      const r = await api.post<{ output: string }>('/api/replication/kcc', { dc_id: dc.dc_id, dest_host: dc.host });
      setKccResult({ dc: dc.name, ok: true, output: r.output });
      reload();
    } catch (e) {
      setKccResult({ dc: dc.name, ok: false, output: errorText(e) });
    } finally { setRunning((r) => ({ ...r, [dc.ntds_dn]: undefined })); }
  };
  return (
    <Page title="Replication topology & settings" description="Sites, site links, per-DC replication options and connection objects (stored in the configuration partition)."
      commands={[{ label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload }]}>
      <ErrorBar error={error} />
      {loading && !data && <Loading />}
      {data && (
        <>
          <Text size={500} weight="semibold">Site links</Text>
          <DataTable compact rows={data.site_links} getKey={(r) => r.dn} onOpen={setEdit} empty="No site links"
            columns={[
              { key: 'name', label: 'Name', primary: true }, { key: 'transport', label: 'Transport' },
              { key: 'sites', label: 'Sites', render: (r) => r.sites.join(', ') },
              { key: 'cost', label: 'Cost' }, { key: 'interval', label: 'Interval', render: (r) => `${r.interval} min` },
              { key: 'change_notification', label: 'Change notification', render: (r) => (r.change_notification ? 'On' : 'Off') },
              { key: 'x', label: '', render: (r) => <Button size="small" appearance="subtle" icon={<EditRegular />} onClick={() => setEdit(r)} /> },
            ]} />
          <Text size={500} weight="semibold">Sites</Text>
          <DataTable compact rows={data.sites} getKey={(r) => r.dn} empty="No sites"
            columns={[
              { key: 'name', label: 'Site' },
              { key: 'dcs', label: 'Domain controllers', render: (r) => data.dcs.filter((d) => d.site === r.name).map((d) => d.name).join(', ') || '—' },
              { key: 'subnets', label: 'Subnets', render: (r) => r.subnets.join(', ') || '—' },
              { key: 'istg', label: 'Inter-site topology generator', render: (r) => r.istg || '—' },
            ]} />
          <Text size={500} weight="semibold">Domain controllers</Text>
          {data.dcs.map((dc) => (
            <Card key={dc.ntds_dn}>
              <CardHeader header={<Text weight="semibold">{dc.name} <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>{dc.host} · {dc.site}</Text></Text>}
                description={!dc.configured ? 'Not added in Settings > Domain controllers (status is still read using the connected DC\'s LDAP settings)' : undefined}
                action={<Tooltip relationship="label" content={dc.ssh ? 'Recalculate this DC\'s replication connections now' : dc.configured ? 'Needs SSH to this DC' : `No console entry is for ${dc.host}: add it, or set an existing entry's host to this name or its IP address`}>
                  <Button size="small" icon={running[dc.ntds_dn] === 'kcc' ? <Spinner size="extra-tiny" /> : <BranchForkRegular />}
                    disabled={!dc.ssh || !!running[dc.ntds_dn]} onClick={() => kcc(dc)}>{running[dc.ntds_dn] === 'kcc' ? 'Running KCC…' : 'Run KCC'}</Button></Tooltip>} />
              <div style={{ display: 'flex', gap: 24, flexWrap: 'wrap' }}>
                <Switch label="Global catalog" checked={dc.flags.IS_GC} onChange={(_, d) => setFlag(dc, 'IS_GC', !!d.checked)} />
                <Switch label="Inbound replication disabled" checked={dc.flags.DISABLE_INBOUND_REPL} onChange={(_, d) => setFlag(dc, 'DISABLE_INBOUND_REPL', !!d.checked)} />
                <Switch label="Outbound replication disabled" checked={dc.flags.DISABLE_OUTBOUND_REPL} onChange={(_, d) => setFlag(dc, 'DISABLE_OUTBOUND_REPL', !!d.checked)} />
              </div>
              {(dc.flags.DISABLE_INBOUND_REPL || dc.flags.DISABLE_OUTBOUND_REPL) && <Info intent="warning">Replication is disabled on this DC. Changes made here or elsewhere will not be exchanged until you re-enable it.</Info>}
              <DataTable compact rows={dc.connections} getKey={(r) => r.dn} empty="No inbound connection objects (the KCC creates them automatically)"
                columns={[
                  { key: 'from', label: 'Replicates from', render: (r) => `${r.from}${r.from_site && r.from_site !== dc.site ? ` (${r.from_site})` : ''}` },
                  { key: 'transport', label: 'Transport' },
                  { key: 'auto_generated', label: 'Created by', render: (r) => (r.auto_generated ? 'KCC (automatic)' : 'Manual') },
                  { key: 'enabled', label: 'Enabled', render: (r) => <Switch checked={r.enabled} onChange={(_, d) => setConn(r, !!d.checked)} /> },
                ]} />
            </Card>
          ))}
        </>
      )}
      {edit && <SiteLinkDialog link={edit} onClose={() => setEdit(null)} onSaved={reload} />}
      {kccResult && (
        <SimpleDialog open wide title={`KCC on ${kccResult.dc}: ${kccResult.ok ? 'finished' : 'failed'}`} onClose={() => setKccResult(null)}>
          {!kccResult.ok && <Info intent="error" title="What to check">{adviceFor(kccResult.output)}</Info>}
          <Mono maxHeight={360}>{kccResult.output || '(no output)'}</Mono>
        </SimpleDialog>
      )}
    </Page>
  );
}

// ------------------------------------------------------------------ logs
// Plain-language advice for the errors that show up in replication actions.
function adviceFor(text: string | null | undefined) {
  const t = (text || '').toLowerCase();
  if (t.includes('ssh') && (t.includes('timed out') || t.includes('no answer'))) return 'The DC did not answer on its SSH port: a firewall on the DC or the network is dropping the connection. Use Settings > Domain controllers > Test SSH for a step-by-step check.';
  if (t.includes('ssh') && t.includes('refused')) return 'Nothing is listening on the SSH port: check that sshd is running and the port in Settings is right.';
  if (t.includes('authentication failed')) return 'The SSH user name or password/key was rejected. Check them in Settings > Domain controllers (and PermitRootLogin for root).';
  if (t.includes('host key')) return 'The DC\'s SSH host key changed. If the DC was rebuilt, reset the pinned key in Settings > Domain controllers.';
  if (t.includes('not configured') || t.includes('not enabled')) return 'SSH is not set up for this DC. Configure it in Settings > Domain controllers.';
  if (t.includes('netname_deleted') || t.includes('connection to the source dc was lost')) return 'The connection to the partner DC dropped: it is probably down or unreachable. Check that it is running.';
  if (t.includes('dns') || t.includes('8524')) return 'A DNS lookup failed: make sure both DCs use AD DNS servers and the partner\'s _msdcs record exists.';
  if (t.includes('access') && t.includes('denied')) return 'Access was denied: check the DCs\' clocks (Kerberos allows 5 minutes) and their computer accounts.';
  if (t.includes('rpc')) return 'RPC could not reach the partner DC: check the firewall allows TCP 135 and 49152-65535 between DCs.';
  return 'See the full message below. The Replication status page lists the current state of every path.';
}

const ACTION_LABELS: Record<string, string> = {
  'replication.replicate': 'Replicate now', 'replication.kcc': 'Run KCC', 'replication.test': 'End-to-end test',
  'replication.dc_options': 'DC replication options', 'replication.site_link': 'Site link change', 'replication.connection': 'Connection enabled/disabled',
};

/** An audit entry about replication, or a current error shown the same way. */
interface LogEntryData {
  action: string;
  success: boolean;
  ts?: number;
  when?: string | null;
  actor?: string;
  dc?: string;
  target: string;
  details?: unknown;
  link?: ReplLink;
}

interface Details {
  error?: string;
  partition?: string;
  text?: string;
  results?: { dc: string; host: string; seconds: number | null; error?: string }[];
}

function parseDetails(d: unknown): Details {
  if (!d) return {};
  if (typeof d === 'object') return d as Details;
  try { return JSON.parse(String(d)); } catch { return { text: String(d) }; }
}

function LogDetail({ entry, onClose }: { entry: LogEntryData; onClose: () => void }) {
  const d = parseDetails(entry.details);
  const err = d.error || (entry.link && entry.link.result_text);
  return (
    <SimpleDialog open wide title={`${ACTION_LABELS[entry.action] || entry.action} · ${entry.success ? 'succeeded' : 'failed'}`} onClose={onClose}>
      <KeyValues items={[
        ['When', entry.ts ? fmtTs(entry.ts) : fmtDate(entry.when)],
        entry.actor ? ['By', entry.actor] : null, entry.dc ? ['Console connected to', entry.dc] : null,
        ['Target', <span key="t" style={{ wordBreak: 'break-all' }}>{entry.target}</span>],
        d.partition ? ['Partition', partitionName(d.partition)] : null,
      ]} />
      {!entry.success && err && (
        <>
          <Info intent="error" title="Error"><span style={{ wordBreak: 'break-word' }}>{err}</span></Info>
          <Info intent="info" title="What to check">{entry.link?.advice || adviceFor(err)}</Info>
        </>
      )}
      {d.results && (
        <DataTable compact rows={d.results} getKey={(r) => r.host}
          columns={[{ key: 'dc', label: 'DC' }, { key: 'seconds', label: 'Arrived after', render: (r) => (r.seconds !== null ? `${r.seconds} s` : '—') }, { key: 'error', label: 'Error' }]} />
      )}
      <Text size={200} weight="semibold">Full record</Text>
      <Mono maxHeight={260}>{JSON.stringify(entry.link || { ...entry, details: d }, null, 2)}</Mono>
    </SimpleDialog>
  );
}

function Logs() {
  const dcs = useAsync(() => api.get<DcConfig[]>('/api/settings/dcs'), []);
  const [dcId, setDcId] = useState('');
  const [hours, setHours] = useState('24');
  const [open, setOpen] = useState<LogEntryData | null>(null);
  const { data, loading, error, reload } = useAsync(() => api.get<{ audit: LogEntryData[]; dc_log_error?: string; dc_log_source?: string; dc_log?: string; showrepl?: string }>('/api/replication/logs', { dc_id: dcId || undefined, hours }), [dcId, hours]);
  const status = useAsync(() => api.get<ReplStatus>('/api/replication/status'), []);
  const current = (status.data?.links || []).filter((l) => l.health === 'failing' || l.health === 'stale');
  return (
    <Page title="Replication logs" description="Replication actions taken in this console, and each DC's own replication log (needs SSH to that DC)."
      commands={[{ label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload }]}>
      <div style={{ display: 'flex', gap: 12, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <SelectField label="Domain controller log" value={dcId} onChange={setDcId}
          options={[{ value: '', label: 'Console actions only' }, ...(dcs.data || []).map((d) => ({ value: String(d.id), label: `${d.name} (${d.host})${d.ssh.enabled ? '' : ' (no SSH)'}` }))]} />
        <SelectField label="Period" value={hours} onChange={setHours}
          options={[['1', 'Last hour'], ['24', 'Last 24 hours'], ['168', 'Last 7 days']].map(([value, label]) => ({ value, label }))} />
      </div>
      <ErrorBar error={error} />
      {loading && !data && <Loading />}
      <Text size={500} weight="semibold">Current replication errors</Text>
      {status.loading && !status.data ? <Loading label="Checking every DC…" /> : (
        <DataTable compact rows={current} getKey={(r) => `${r.destination}|${r.source}|${r.partition}`} empty="No replication errors right now"
          onOpen={(l) => setOpen({ action: 'replication.status', success: false, when: l.last_attempt, target: `${l.source} → ${l.destination}`, details: { partition: l.partition, error: `${l.consecutive_failures} failed attempt(s): ${l.result_text} (error ${l.result})` }, link: l })}
          columns={[
            { key: 'destination', label: 'Path', primary: true, render: (r) => `${r.destination} ← ${r.source}` },
            { key: 'partition', label: 'Partition', render: (r) => partitionName(r.partition) },
            { key: 'last_attempt', label: 'Last attempt', render: (r) => fmtDate(r.last_attempt) || '—' },
            { key: 'result_text', label: 'Error', render: (r) => <span style={{ color: tokens.colorPaletteRedForeground1 }}>{r.result_text}</span> },
          ]} />
      )}
      {data && (
        <>
          <Text size={500} weight="semibold">Console actions</Text>
          <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Click an entry to see its details and, for failures, the full error and what to check.</Text>
          <DataTable compact rows={data.audit} getKey={(r) => `${r.ts}${r.target}`} onOpen={setOpen} empty="No replication changes made through the console in this period"
            columns={[
              { key: 'ts', label: 'Time', primary: true, render: (r) => fmtTs(r.ts) }, { key: 'actor', label: 'By' },
              { key: 'action', label: 'Action', render: (r) => ACTION_LABELS[r.action] || r.action.replace('replication.', '') },
              { key: 'target', label: 'Target', render: (r) => <span style={{ wordBreak: 'break-all' }}>{r.target}</span> },
              { key: 'success', label: 'Result', render: (r) => (r.success ? <Badge appearance="tint" color="success">OK</Badge>
                : <span><Badge appearance="tint" color="danger">Failed</Badge> <Text size={200} style={{ color: tokens.colorPaletteRedForeground1 }}>{(parseDetails(r.details).error || '').slice(0, 70)}{(parseDetails(r.details).error || '').length > 70 ? '…' : ''}</Text></span>) },
            ]} />
          {dcId && (
            <>
              <Text size={500} weight="semibold">Domain controller log</Text>
              {data.dc_log_error ? <Info intent="warning">{data.dc_log_error}</Info> : (
                <>
                  <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>{data.dc_log_source}</Text>
                  <Mono maxHeight={420}>{data.dc_log?.trim() || 'No replication-related log lines in this period.'}</Mono>
                  {data.showrepl && (<><Text weight="semibold">Current replication state (showrepl)</Text><Mono maxHeight={420}>{data.showrepl}</Mono></>)}
                </>
              )}
            </>
          )}
        </>
      )}
      {open && <LogDetail entry={open} onClose={() => setOpen(null)} />}
    </Page>
  );
}

export default function Replication() {
  return (
    <Routes>
      <Route path="status" element={<Status />} />
      <Route path="topology" element={<Topology />} />
      <Route path="logs" element={<Logs />} />
      <Route path="sysvol" element={<SysvolReplication />} />
      <Route path="add-dc" element={<AddDomainController />} />
      <Route path="*" element={<Navigate to="status" replace />} />
    </Routes>
  );
}
