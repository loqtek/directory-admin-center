import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Badge, Button, Card, CardHeader, Checkbox, Input, Spinner, Switch, Tab, TabList, Text, makeStyles, tokens } from '@fluentui/react-components';
import {
  ArrowSyncRegular, CheckmarkCircleFilled, DismissCircleFilled, ErrorCircleFilled, InfoRegular, LockClosedRegular, PauseRegular, PlayRegular, PulseRegular,
  ServerRegular, ShieldErrorRegular, WarningFilled,
} from '@fluentui/react-icons';
import { useAuth } from '../App.tsx';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Loading, Mono, Page, SelectField, SimpleDialog, errorText, useUi } from '../components/common.tsx';
import type { ConfirmOptions, Notify } from '../components/common.tsx';
import { fmtTs, ouPath } from '../util.ts';

const useStyles = makeStyles({
  tiles: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(170px, 1fr))', gap: '12px' },
  tile: { padding: '14px 16px', cursor: 'pointer', ':hover': { boxShadow: tokens.shadow8 } },
  num: { fontSize: '28px', fontWeight: 600, lineHeight: '34px' },
  grid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: '16px', alignItems: 'start' },
  feed: { display: 'grid', gridTemplateColumns: '92px 84px 1fr', gap: '4px 12px', fontSize: '13px', alignItems: 'baseline' },
});

// ------------------------------------------------------------------ API shapes
interface LiveDc {
  id: number;
  name: string;
  host: string;
  type: string;
  ssh: boolean;
  ok: boolean;
  error?: string | null;
  latency_ms: number;
  skew?: number | null;
  cert_days: number | null;
}

/** /api/live/summary */
interface Summary {
  dcs: LiveDc[];
  locked: { dn: string; account: string; name?: string; time: number }[];
  bad: { account: string; count: number; time: number; dc: string; locked?: boolean }[];
  signins: { account: string; time: number; dc: string; computer?: boolean }[];
  counts_bad: boolean;
  hours: number;
  me?: string;
}

interface AttentionItem {
  severity: 'error' | 'warning' | 'info';
  title: string;
  detail?: string | null;
  link?: string;
}

interface ChangeRow {
  k?: string;
  usn: number;
  dn: string;
  time?: string;
  what: 'created' | 'deleted' | 'changed';
  type: string;
  name: string;
  account?: string;
  attrs: string[];
  quiet?: boolean;
}

/** A line of a DC log followed over SSH. */
interface LogLine {
  n: number;
  t?: number;
  x: string;
}

/** A line of Samba's sign-in log, parsed. */
interface SigninLine extends LogLine {
  ev: { time?: string; account?: string; ok: boolean; why: string; workstation?: string; from?: string; service: string };
}

/** /api/live/hits: one sign-in or service use on a DC. */
interface Hit {
  n: string;
  time?: string;
  kind: 'sign-in' | 'access';
  ok: boolean;
  why: string;
  user: string;
  account: string;
  realm: string;
  netbios: string;
  workstation: string;
  ip: string;
  protocol: string;
  method: string;
  activity: string;
  computer: boolean;
  dc: string;
  dc_id: number;
}

interface HitsDc {
  id: number;
  name: string;
  recording: boolean | null;
  full: boolean;
  error?: string | null;
}

interface AuditRow {
  id: number;
  ts: number;
  actor: string;
  action: string;
  target: string;
  success: boolean;
}

const clock = (t: number | null | undefined) => (t ? new Date(t * 1000).toLocaleTimeString() : '');
const ago = (t: number | null | undefined) => {
  if (!t) return '';
  const s = Math.max(0, Date.now() / 1000 - t);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
};

// Was there a person here recently? Background polling alone must not keep the session alive.
let lastInput = Date.now();
['mousemove', 'keydown', 'click', 'scroll'].forEach((e) => window.addEventListener(e, () => { lastInput = Date.now(); }, { passive: true, capture: true }));
const poll = <T,>(url: string, params?: Record<string, string | number | boolean | undefined>) => api.get<T>(url, params, { background: Date.now() - lastInput > 60000 });

/** Calls fn every `ms` while mounted, not paused and the tab is visible. */
function usePoll(fn: () => unknown, ms: number, paused: boolean, deps: React.DependencyList) {
  const saved = useRef(fn);
  saved.current = fn;
  useEffect(() => {
    if (paused) return undefined;
    let stop = false; let t: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      if (!document.hidden) await saved.current();
      if (!stop) t = setTimeout(tick, ms);
    };
    tick();
    return () => { stop = true; clearTimeout(t); };
  }, [paused, ms, ...deps]); // eslint-disable-line react-hooks/exhaustive-deps
}

// ------------------------------------------------------------------ overview
const SEV: Record<AttentionItem['severity'], [React.ReactElement, string]> = {
  error: [<ErrorCircleFilled key="e" color={tokens.colorPaletteRedForeground1} />, 'Problem'],
  warning: [<WarningFilled key="w" color={tokens.colorPaletteMarigoldForeground1} />, 'Warning'],
  info: [<InfoRegular key="i" />, 'For information'],
};

function Overview({ sum, att, failed, go }: { sum: Summary | null; att: { items: AttentionItem[] } | null; failed: number | null; go: (tab: string) => void }) {
  const s = useStyles();
  const nav = useNavigate();
  if (!sum) return <Loading />;
  const down = sum.dcs.filter((d) => !d.ok);
  const skewed = sum.dcs.filter((d) => d.ok && Math.abs(d.skew || 0) > 120);
  const wrong = sum.bad.reduce((n, b) => n + b.count, 0);
  const tile = (icon: React.ReactElement, label: string, value: React.ReactNode, bad: boolean, onClick: () => void) => (
    <Card className={s.tile} onClick={onClick}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', fontSize: 18, color: bad ? tokens.colorPaletteRedForeground1 : tokens.colorBrandForeground1 }}>{icon}<Text size={200} style={{ color: tokens.colorNeutralForeground2 }}>{label}</Text></div>
      <div className={s.num} style={{ color: bad ? tokens.colorPaletteRedForeground1 : undefined }}>{value}</div>
    </Card>
  );
  const items: AttentionItem[] = [
    ...down.map((d) => ({ severity: 'error' as const, title: `${d.name} isn't answering`, detail: d.error, link: '/dcs' })),
    ...(skewed.length && skewed.length === sum.dcs.filter((d) => d.ok).length
      ? [{ severity: 'warning' as const, title: 'This console\'s clock is wrong, or every DC\'s is', detail: `They're ${Math.round(Math.abs(skewed[0].skew || 0) / 60)} minutes apart. If the DCs agree with each other, check the clock of the computer running the console.` }]
      : skewed.map((d) => ({ severity: 'error' as const, title: `${d.name}'s clock is ${Math.round(Math.abs(d.skew || 0) / 60)} minutes off`, detail: 'Sign-ins fail once clocks are more than 5 minutes apart. Fix time synchronization on it.' }))),
    ...sum.dcs.filter((d): d is LiveDc & { cert_days: number } => d.cert_days !== null && d.cert_days < 21).map((d) => ({ severity: d.cert_days < 0 ? 'error' as const : 'warning' as const, title: d.cert_days < 0 ? `${d.name}'s LDAPS certificate has expired` : `${d.name}'s LDAPS certificate expires in ${d.cert_days} days`, link: '/certificates/ldaps' })),
    ...(att?.items || []),
  ];
  return (
    <>
      <div className={s.tiles}>
        {tile(<ServerRegular />, 'DCs answering', `${sum.dcs.length - down.length} / ${sum.dcs.length}`, down.length > 0, () => nav('/dcs'))}
        {tile(<LockClosedRegular />, 'Locked out now', sum.locked.length, sum.locked.length > 0, () => go('signins'))}
        {tile(<ShieldErrorRegular />, 'Wrong passwords, 24 h', sum.counts_bad ? wrong : 'Off', wrong > 20, () => go('signins'))}
        {tile(<DismissCircleFilled />, 'Failed console actions, 24 h', failed ?? '…', false, () => go('console'))}
      </div>
      <div className={s.grid}>
        <Card>
          <CardHeader header={<Text weight="semibold">Needs attention</Text>} />
          {!att && <Spinner size="tiny" label="Checking replication, passwords and certificates…" />}
          {att && items.length === 0 && <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}><CheckmarkCircleFilled color={tokens.colorPaletteGreenForeground1} /><Text>Nothing right now</Text></div>}
          {items.map((x, i) => (
            <div key={i} style={{ display: 'grid', gridTemplateColumns: '20px 1fr auto', gap: 8, alignItems: 'start', padding: '3px 0' }}>
              <span title={SEV[x.severity][1]} style={{ paddingTop: 2 }}>{SEV[x.severity][0]}</span>
              <div><Text weight="semibold">{x.title}</Text>{x.detail && <Text size={200} block style={{ color: tokens.colorNeutralForeground3, overflowWrap: 'anywhere' }}>{x.detail}</Text>}</div>
              {x.link && <Button size="small" appearance="subtle" onClick={() => nav(x.link || '/')}>Open</Button>}
            </div>
          ))}
        </Card>
        <Card>
          <CardHeader header={<Text weight="semibold">Domain controllers</Text>} description="Asked over LDAPS just now" />
          {sum.dcs.map((d) => (
            <div key={d.id} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', padding: '3px 0' }}>
              {d.ok ? <CheckmarkCircleFilled color={tokens.colorPaletteGreenForeground1} /> : <DismissCircleFilled color={tokens.colorPaletteRedForeground1} />}
              <div style={{ flex: 1, minWidth: 0 }}><Text>{d.name}</Text><Text size={200} block style={{ color: tokens.colorNeutralForeground3, overflowWrap: 'anywhere' }}>{d.ok ? d.host : d.error}</Text></div>
              {d.ok && <Badge appearance="tint" color={d.latency_ms > 1500 ? 'warning' : 'success'}>{d.latency_ms} ms</Badge>}
            </div>
          ))}
        </Card>
      </div>
    </>
  );
}

// ------------------------------------------------------------------ directory changes
const WHAT_COLOR: Record<ChangeRow['what'], 'success' | 'danger' | 'brand'> = { created: 'success', deleted: 'danger', changed: 'brand' };

function Changes({ paused }: { paused: boolean }) {
  const [rows, setRows] = useState<ChangeRow[]>([]);
  const [dc, setDc] = useState('');
  const [quiet, setQuiet] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [filter, setFilter] = useState('');
  const pos = useRef({ usn: 0, host: '' });
  usePoll(async () => {
    try {
      const r = await poll<{ usn: number; host: string; dc: string; reset?: boolean; rows: ChangeRow[] }>('/api/live/changes', pos.current);
      pos.current = { usn: r.usn, host: r.host };
      setDc(r.dc); setError(null);
      setRows((old) => (r.reset ? r.rows : [...r.rows, ...old].slice(0, 600)).map((x, i) => ({ ...x, k: x.k || `${x.usn}-${x.dn}-${i}-${Date.now()}` })));
    } catch (e) { setError(e); }
  }, 4000, paused, []);
  const f = filter.toLowerCase();
  const shown = rows.filter((r) => (quiet || !r.quiet) && (!f || `${r.name} ${r.account} ${r.dn} ${r.type} ${r.attrs.join(' ')}`.toLowerCase().includes(f)));
  return (
    <>
      <div style={{ display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap' }}>
        <Input placeholder="Filter" value={filter} onChange={(_, d) => setFilter(d.value)} />
        <Checkbox label="Also show routine updates (sign-in timestamps, DNS)" checked={quiet} onChange={(_, d) => setQuiet(!!d.checked)} />
      </div>
      <ErrorBar error={error} />
      <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Read over LDAPS from {dc || '…'}. The directory doesn't record who made a change; changes made in this console are on the Console tab with a name.</Text>
      <DataTable compact rows={shown} getKey={(r) => r.k || `${r.usn}-${r.dn}`} pageSize={100} empty="No changes yet. Leave this open and they'll appear here."
        columns={[
          { key: 'time', label: 'When', render: (r) => (r.time ? fmtTs(new Date(r.time).getTime() / 1000) : '') },
          { key: 'what', label: 'What', render: (r) => <Badge appearance="tint" color={WHAT_COLOR[r.what]}>{r.what}</Badge> },
          { key: 'type', label: 'Type' },
          { key: 'name', label: 'Name', render: (r) => <span>{r.name}{r.account && r.account !== r.name ? <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}> {r.account}</Text> : null}</span> },
          { key: 'attrs', label: 'Changed', render: (r) => r.attrs.slice(0, 8).join(', ') + (r.attrs.length > 8 ? ` and ${r.attrs.length - 8} more` : '') },
          { key: 'dn', label: 'Where', render: (r) => ouPath(r.what === 'deleted' ? r.dn : r.dn.split(/(?<!\\),/).slice(1).join(',')) },
        ]} />
    </>
  );
}

// ------------------------------------------------------------------ sign-ins
function Signins({ sum, reload, paused, dcs }: { sum: Summary | null; reload: () => void; paused: boolean; dcs: LiveDc[] }) {
  const { me } = useAuth();
  const can = (p: string) => (me.permissions || []).includes(p);
  const { notify, confirm } = useUi();
  const [busy, setBusy] = useState<string | null>(null);
  if (!sum) return <Loading />;
  const unlock = async (u: Summary['locked'][number]) => {
    setBusy(u.dn);
    try {
      const r = await api.post<{ results: { ok: boolean; error?: string }[] }>('/api/users/unlock', { dns: [u.dn] });
      if (r.results[0].ok) notify.success(`${u.account} unlocked`); else throw new Error(r.results[0].error);
      setTimeout(reload, 8500);
    } catch (e) { notify.error(e); } finally { setBusy(null); }
  };
  return (
    <>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))', gap: 16, alignItems: 'start' }}>
        <Card>
          <CardHeader header={<Text weight="semibold">Locked out now</Text>} />
          <DataTable compact rows={sum.locked} getKey={(r) => r.dn} empty="Nobody is locked out"
            columns={[
              { key: 'account', label: 'Account', render: (r) => <span>{r.account}{r.name && <Text size={200} block style={{ color: tokens.colorNeutralForeground3 }}>{r.name}</Text>}</span> },
              { key: 'time', label: 'Since', render: (r) => ago(r.time) },
              { key: 'x', label: '', render: (r) => can('users.password') && <Button size="small" disabled={busy === r.dn} onClick={() => unlock(r)}>Unlock</Button> },
            ]} />
        </Card>
        <Card>
          <CardHeader header={<Text weight="semibold">Wrong passwords</Text>} description={`Last ${sum.hours} hours, added up over all DCs`} />
          <DataTable compact rows={sum.bad} getKey={(r) => r.account} pageSize={15} empty={sum.counts_bad ? 'None' : 'Samba only counts these once the domain has a lockout policy (Domain > Password policies). Or record sign-ins below.'}
            columns={[
              { key: 'account', label: 'Account', render: (r) => <span>{r.account} {r.locked && <Badge size="small" appearance="tint" color="danger">locked</Badge>}</span> },
              { key: 'count', label: 'Tries in a row', sort: (r) => r.count },
              { key: 'time', label: 'Last', sort: (r) => r.time, render: (r) => `${ago(r.time)} on ${r.dc}` },
            ]} />
        </Card>
        <Card>
          <CardHeader header={<Text weight="semibold">Last sign-ins</Text>} description="One line per account, newest first" />
          <DataTable compact rows={sum.signins.filter((x) => !x.computer)} getKey={(r) => r.account} pageSize={15} empty="None"
            columns={[{ key: 'account', label: 'Account' }, { key: 'time', label: 'When', sort: (r) => r.time, render: (r) => ago(r.time) }, { key: 'dc', label: 'On' }]} />
        </Card>
      </div>
      {can('dcs.manage') && <SigninLog dcs={dcs} paused={paused} me={sum.me} confirm={confirm} notify={notify} />}
    </>
  );
}

/** Follows one log of one DC. */
interface LogState<L> {
  lines: L[];
  error: string | null;
  alive: boolean;
  loaded: boolean;
}

function useLog<L extends LogLine = LogLine>(dcId: number | null | undefined, source: string, paused: boolean, keep = 1500): LogState<L> {
  const [st, setSt] = useState<LogState<L>>({ lines: [], error: null, alive: true, loaded: false });
  const last = useRef(0);
  useEffect(() => { last.current = 0; setSt({ lines: [], error: null, alive: true, loaded: false }); }, [dcId, source]);
  usePoll(async () => {
    if (!dcId || !source) return;
    try {
      const r = await poll<{ last: number; reset?: boolean; lines: L[]; error: string | null; alive: boolean }>('/api/live/logs', { dc_id: dcId, source, after: last.current });
      last.current = r.last;
      setSt((p) => ({ lines: [...(r.reset ? [] : p.lines), ...r.lines].slice(-keep), error: r.error, alive: r.alive, loaded: true }));
    } catch (e) { setSt((p) => ({ ...p, error: errorText(e), loaded: true })); }
  }, 2000, paused || !dcId, [dcId, source]);
  return st;
}

function SigninLog({ dcs, paused, me, confirm, notify }: {
  dcs: LiveDc[]; paused: boolean; me?: string; confirm: (o: ConfirmOptions) => Promise<boolean>; notify: Notify;
}) {
  const able = dcs.filter((d) => d.ssh && d.type !== 'windows');
  const [dcId, setDcId] = useState<number | undefined>(able[0]?.id);
  const [on, setOn] = useState<boolean | null>(null);
  const [full, setFull] = useState(true);
  const [own, setOwn] = useState(false);
  const [failedOnly, setFailedOnly] = useState(false);
  useEffect(() => {
    setOn(null);
    if (dcId) api.get<{ on: boolean; full: boolean }>('/api/live/signin-log', { dc_id: dcId }).then((r) => { setOn(r.on); setFull(r.full); }).catch(() => setOn(false));
  }, [dcId]);
  const log = useLog<SigninLine>(on ? dcId : null, 'signins', paused);
  const dc = able.find((d) => d.id === dcId);
  const turn = async (v: boolean, update = false) => {
    if (!dc) return;
    if (!(await confirm({ title: update ? `Also record service use on ${dc.name}` : v ? `Record sign-ins on ${dc.name}` : `Stop recording sign-ins on ${dc.name}`, confirmLabel: update ? 'Update' : v ? 'Turn on' : 'Turn off',
      message: `${update ? `Changes the setting in ${dc.name}'s smb.conf, after checking and backing it up, so the log also shows each use of LDAP, file shares and RPC (Live hits).` : v ? `Adds one setting to ${dc.name}'s smb.conf, after checking and backing it up. Samba then writes every sign-in attempt, successful or not, and each use of LDAP, file shares and RPC, to a log on that DC.` : 'Removes the setting again. The log that was already written stays on the DC.'}\n\nSamba on ${dc.name} restarts for this, so sign-ins through it pause for a few seconds.` }))) return;
    try { const r = await api.post<{ restarted?: boolean }>('/api/live/signin-log', { dc_id: dcId, on: v }); setOn(v); setFull(true); notify.success(v ? 'Recording sign-ins' : 'Stopped', r.restarted ? undefined : 'Restart Samba on this DC yourself to apply it'); } catch (e) { notify.error(e); }
  };
  if (!able.length) return <Info>To see every sign-in attempt with where it came from, set up SSH for a Samba DC (Settings &gt; Domain controllers).</Info>;
  const mine = (e: SigninLine['ev']) => /LDAP/i.test(e.service) && (e.account || '').toLowerCase().split('@')[0] === (me || '').toLowerCase();
  const shown = log.lines.filter((l) => (own || !mine(l.ev)) && (!failedOnly || !l.ev.ok)).slice().reverse();
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">Every sign-in attempt, live</Text>} description="From Samba's sign-in log, over SSH. Each DC only sees its own sign-ins." />
      <div style={{ display: 'flex', gap: 16, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <div style={{ minWidth: 200 }}><SelectField label="Domain controller" value={String(dcId)} onChange={(x) => setDcId(Number(x))} options={able.map((d) => ({ value: String(d.id), label: d.name }))} /></div>
        {on !== null && <Switch checked={on} onChange={(_, d) => turn(!!d.checked)} label="Record sign-ins on this DC" />}
        {on && !full && <Button size="small" onClick={() => turn(true, true)}>Update</Button>}
        {on && <Checkbox label="Only failures" checked={failedOnly} onChange={(_, d) => setFailedOnly(!!d.checked)} />}
        {on && <Checkbox label="Include this console's own" checked={own} onChange={(_, d) => setOwn(!!d.checked)} />}
      </div>
      {on === null && <Spinner size="tiny" label="Checking…" />}
      {on === false && <Text style={{ color: tokens.colorNeutralForeground3 }}>Off. Turn it on to see who signs in, from where, and why attempts fail.</Text>}
      {on && log.error && <Info intent="warning">{log.error}</Info>}
      {on && (
        <DataTable compact rows={shown} getKey={(r) => r.n} pageSize={50} empty={log.loaded ? 'No sign-ins yet' : 'Connecting…'}
          columns={[
            { key: 't', label: 'When', render: (r) => (r.ev.time ? new Date(r.ev.time.replace(/([+-]\d\d)(\d\d)$/, '$1:$2')).toLocaleString() : clock(r.t)) },
            { key: 'account', label: 'Account', render: (r) => r.ev.account || '(anonymous)' },
            { key: 'why', label: 'Result', render: (r) => <Badge appearance="tint" color={r.ev.ok ? 'success' : 'danger'}>{r.ev.why}</Badge> },
            { key: 'from', label: 'From', render: (r) => [r.ev.workstation, r.ev.from].filter(Boolean).join(' · ') },
            { key: 'service', label: 'How', render: (r) => r.ev.service },
          ]} />
      )}
    </Card>
  );
}

// ------------------------------------------------------------------ live hits on every DC
const hitTime = (h: Hit) => (h.time ? new Date(h.time.replace(/([+-]\d\d)(\d\d)$/, '$1:$2')).getTime() : 0);

/** A computer that used both LDAP and SYSVOL (SMB) within a minute was most likely refreshing Group Policy. */
function withGpoGuess(rows: Hit[]): Hit[] {
  const seen = new Map<string, { ldap: number[]; smb: number[] }>();
  rows.forEach((h) => {
    if (!h.computer || h.kind !== 'access') return;
    const k = `${h.user}|${h.ip}`;
    const s = seen.get(k) || { ldap: [], smb: [] };
    if (h.protocol === 'LDAP') s.ldap.push(hitTime(h)); else if (/^SMB/.test(h.protocol)) s.smb.push(hitTime(h));
    seen.set(k, s);
  });
  return rows.map((h) => {
    const s = h.computer && h.kind === 'access' ? seen.get(`${h.user}|${h.ip}`) : undefined;
    if (!s) return h;
    const t = hitTime(h);
    const other = h.protocol === 'LDAP' ? s.smb : /^SMB/.test(h.protocol) ? s.ldap : [];
    return other.some((x) => Math.abs(x - t) < 60000) ? { ...h, activity: 'Group Policy refresh (likely)' } : h;
  });
}

function LiveHits({ paused }: { paused: boolean }) {
  const [hits, setHits] = useState<Hit[]>([]);
  const [dcs, setDcs] = useState<HitsDc[] | null>(null);
  const [me, setMe] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [dc, setDc] = useState('');
  const [filter, setFilter] = useState('');
  const [failedOnly, setFailedOnly] = useState(false);
  const [own, setOwn] = useState(false);
  const [dcTraffic, setDcTraffic] = useState(false);
  const cursor = useRef('');
  usePoll(async () => {
    try {
      const r = await poll<{ hits: Hit[]; cursor: string; dcs: HitsDc[]; me: string }>('/api/live/hits', { cursor: cursor.current });
      cursor.current = r.cursor; setDcs(r.dcs); setMe(r.me); setError(null);
      if (r.hits.length) setHits((old) => [...r.hits.slice().reverse(), ...old].slice(0, 1500));
    } catch (e) { setError(e); }
  }, 3000, paused, []);
  const f = filter.toLowerCase();
  const mine = (h: Hit) => h.protocol === 'LDAP' && h.account.toLowerCase() === me.toLowerCase();
  const shown = withGpoGuess(hits).filter((h) => (!dc || String(h.dc_id) === dc) && (!failedOnly || !h.ok) && (own || !mine(h))
    && (dcTraffic || !/^DC-to-DC/.test(h.activity))
    && (!f || [h.user, h.ip, h.workstation, h.realm, h.netbios, h.activity, h.protocol].some((x) => (x || '').toLowerCase().includes(f))));
  const off = (dcs || []).filter((d) => d.recording === false);
  const partial = (dcs || []).filter((d) => d.recording && !d.full);
  const broken = (dcs || []).filter((d) => d.error);
  if (dcs && !dcs.length) return <Info>Live hits are read from each Samba DC's sign-in log over SSH. Set up SSH for a Samba DC in Settings &gt; Domain controllers.</Info>;
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">Live hits on each domain controller</Text>}
        description="Every sign-in and every use of LDAP, file shares and RPC, from each DC's own sign-in log. The DC can't see which program on the computer asked, so the activity is a best guess." />
      <div style={{ display: 'flex', gap: 16, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <div style={{ minWidth: 180 }}><SelectField label="Domain controller" value={dc} onChange={setDc} options={[{ value: '', label: 'All' }, ...(dcs || []).map((d) => ({ value: String(d.id), label: d.name }))]} /></div>
        <Input placeholder="Filter by user, IP, computer, realm…" value={filter} onChange={(_, d) => setFilter(d.value)} style={{ minWidth: 260 }} />
        <Checkbox label="Only failures" checked={failedOnly} onChange={(_, d) => setFailedOnly(!!d.checked)} />
        <Checkbox label="Include this console's own" checked={own} onChange={(_, d) => setOwn(!!d.checked)} />
        <Checkbox label="Include DC-to-DC traffic" checked={dcTraffic} onChange={(_, d) => setDcTraffic(!!d.checked)} />
      </div>
      <ErrorBar error={error} />
      {!!off.length && <Info>Not recorded on {off.map((d) => d.name).join(', ')}. Turn on "Record sign-ins" for {off.length === 1 ? 'it' : 'them'} on the Sign-ins tab.</Info>}
      {!!partial.length && <Info intent="warning">{partial.map((d) => d.name).join(', ')} only {partial.length === 1 ? 'records' : 'record'} sign-ins, not service use (Group Policy, file shares, lookups). Choose "Update" on the Sign-ins tab to include it.</Info>}
      {broken.map((d) => <Info key={d.id} intent="warning" title={d.name}>{d.error}</Info>)}
      <DataTable compact rows={shown} getKey={(r) => r.n} pageSize={100} empty={dcs ? 'Nothing yet. New hits appear here as they happen.' : 'Connecting…'}
        columns={[
          { key: 'time', label: 'When', sort: (r) => hitTime(r), render: (r) => (r.time ? new Date(hitTime(r)).toLocaleTimeString() : '') },
          { key: 'user', label: 'Who', render: (r) => r.user || '(anonymous)' },
          { key: 'activity', label: 'Activity' },
          { key: 'from', label: 'From', render: (r) => [r.workstation, r.ip].filter(Boolean).join(' · ') },
          { key: 'protocol', label: 'How', render: (r) => [r.protocol, r.method].filter(Boolean).join(' · ') },
          { key: 'realm', label: 'Realm' },
          { key: 'dc', label: 'DC' },
          { key: 'ok', label: 'Result', render: (r) => <Badge appearance="tint" color={r.ok ? 'success' : 'danger'}>{r.why}</Badge> },
        ]} />
    </Card>
  );
}

// ------------------------------------------------------------------ console activity
function ConsoleFeed({ paused }: { paused: boolean }) {
  const [rows, setRows] = useState<AuditRow[]>([]);
  const [failed, setFailed] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [open, setOpen] = useState<AuditRow | null>(null);
  const last = useRef(0);
  useEffect(() => { last.current = 0; setRows([]); }, [failed]);
  usePoll(async () => {
    try {
      const r = await poll<{ last: number; rows: AuditRow[] }>('/api/live/audit', { after: last.current, failed });
      const firstLoad = !last.current;
      last.current = r.last; setError(null);
      if (r.rows.length) setRows((old) => (firstLoad ? r.rows : [...r.rows, ...old]).slice(0, 500));
    } catch (e) { setError(e); }
  }, 3000, paused, [failed]);
  return (
    <>
      <Checkbox label="Only failures" checked={failed} onChange={(_, d) => setFailed(!!d.checked)} />
      <ErrorBar error={error} />
      <DataTable compact rows={rows} getKey={(r) => r.id} onOpen={setOpen} pageSize={100} empty="Nothing yet"
        columns={[
          { key: 'ts', label: 'When', primary: true, render: (r) => fmtTs(r.ts) }, { key: 'actor', label: 'Who' },
          { key: 'action', label: 'What' }, { key: 'target', label: 'On' },
          { key: 'success', label: 'Result', render: (r) => <Badge appearance="tint" color={r.success ? 'success' : 'danger'}>{r.success ? 'Done' : 'Failed'}</Badge> },
        ]} />
      {open && <SimpleDialog open wide title={open.action} onClose={() => setOpen(null)}><Mono>{JSON.stringify(open, null, 2)}</Mono></SimpleDialog>}
    </>
  );
}

// ------------------------------------------------------------------ DC logs
const LOG_SOURCES: [string, string][] = [['samba', 'Samba'], ['service', 'Samba service'], ['system', 'System warnings and errors'], ['sysvol', 'SYSVOL replication'], ['ssh', 'SSH sign-ins']];
const isBad = (x: string) => /\b(error|fail(ed|ure)?|denied|panic|fatal|critical|NT_STATUS_(?!OK))/i.test(x);

function DcLogs({ dcs, paused }: { dcs: LiveDc[]; paused: boolean }) {
  const able = dcs.filter((d) => d.ssh && d.type !== 'windows');
  const [dcId, setDcId] = useState<number | undefined>(able[0]?.id);
  const [source, setSource] = useState('samba');
  const [filter, setFilter] = useState('');
  const [bad, setBad] = useState(false);
  const [follow, setFollow] = useState(true);
  const box = useRef<HTMLPreElement>(null);
  const log = useLog(dcId, source, paused);
  const f = filter.toLowerCase();
  const shown = log.lines.filter((l) => (!bad || isBad(l.x)) && (!f || l.x.toLowerCase().includes(f)));
  useEffect(() => { if (follow && box.current) box.current.scrollTop = box.current.scrollHeight; }, [shown.length, follow]);
  if (!able.length) return <Info>Logs are read over SSH. Set it up for a Samba DC in Settings &gt; Domain controllers.</Info>;
  return (
    <>
      <div style={{ display: 'flex', gap: 16, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <div style={{ minWidth: 180 }}><SelectField label="Domain controller" value={String(dcId)} onChange={(x) => setDcId(Number(x))} options={able.map((d) => ({ value: String(d.id), label: d.name }))} /></div>
        <div style={{ minWidth: 220 }}><SelectField label="Log" value={source} onChange={setSource} options={LOG_SOURCES.map(([value, label]) => ({ value, label }))} /></div>
        <Input placeholder="Filter" value={filter} onChange={(_, d) => setFilter(d.value)} />
        <Checkbox label="Only problems" checked={bad} onChange={(_, d) => setBad(!!d.checked)} />
        <Checkbox label="Follow" checked={follow} onChange={(_, d) => setFollow(!!d.checked)} />
      </div>
      {log.error && <Info intent="warning">{log.error}</Info>}
      <pre ref={box} onScroll={(e) => { const el = e.currentTarget; const end = el.scrollHeight - el.scrollTop - el.clientHeight < 30; if (end !== follow) setFollow(end); }}
        style={{ background: '#0d1117', color: '#e6e6e6', fontFamily: 'Cascadia Code, Consolas, monospace', fontSize: 12, lineHeight: 1.45, padding: 12, borderRadius: 6, height: '55vh', minHeight: 240, overflow: 'auto', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0 }}>
        {shown.length ? shown.map((l) => <div key={l.n} style={{ color: isBad(l.x) ? '#ff7b72' : undefined }}>{l.x}</div>) : log.loaded ? (log.lines.length ? 'No lines match the filter' : 'Nothing in this log yet. New lines appear here.') : 'Connecting…'}
      </pre>
    </>
  );
}

// ------------------------------------------------------------------ page
export default function Live() {
  const { me } = useAuth();
  const canLogs = (me.permissions || []).includes('dcs.manage');
  const [tab, setTab] = useState('overview');
  const [paused, setPaused] = useState(false);
  const [sum, setSum] = useState<Summary | null>(null);
  const [att, setAtt] = useState<{ items: AttentionItem[] } | null>(null);
  const [failed, setFailed] = useState<number | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [at, setAt] = useState<number | null>(null);
  const load = useCallback(async () => {
    try { setSum(await poll<Summary>('/api/live/summary')); setAt(Date.now() / 1000); setError(null); } catch (e) { setError(e); }
    try { setFailed((await poll<{ count: number }>('/api/live/failures')).count); } catch { /* shown as … */ }
  }, []);
  const loadAtt = useCallback(async () => { try { setAtt(await poll<{ items: AttentionItem[] }>('/api/live/attention')); } catch { setAtt({ items: [] }); } }, []);
  usePoll(load, 15000, paused, []);
  usePoll(loadAtt, 120000, paused, []);
  return (
    <Page title="Live activity" description="What's happening in your domain right now. Updates by itself."
      commands={[
        { label: paused ? 'Resume' : 'Pause', icon: paused ? <PlayRegular /> : <PauseRegular />, onClick: () => setPaused(!paused) },
        { label: 'Refresh now', icon: <ArrowSyncRegular />, onClick: () => { load(); loadAtt(); } },
      ]}
      actions={<Badge appearance="tint" color={paused ? 'warning' : error ? 'danger' : 'success'} icon={<PulseRegular />}>{paused ? 'Paused' : error ? 'Not updating' : `Live${at ? ` · ${clock(at)}` : ''}`}</Badge>}>
      <TabList selectedValue={tab} onTabSelect={(_, d) => setTab(String(d.value))}>
        <Tab value="overview">Overview</Tab>
        <Tab value="signins">Sign-ins</Tab>
        <Tab value="changes">Directory changes</Tab>
        <Tab value="console">Console</Tab>
        {canLogs && <Tab value="hits">Live hits</Tab>}
        {canLogs && <Tab value="logs">DC logs</Tab>}
      </TabList>
      <ErrorBar error={error} title="Couldn't update" />
      {tab === 'overview' && <Overview sum={sum} att={att} failed={failed} go={setTab} />}
      {tab === 'signins' && <Signins sum={sum} reload={load} paused={paused} dcs={sum?.dcs || []} />}
      {tab === 'changes' && <Changes paused={paused} />}
      {tab === 'console' && <ConsoleFeed paused={paused} />}
      {tab === 'hits' && <LiveHits paused={paused} />}
      {tab === 'logs' && sum && <DcLogs dcs={sum.dcs} paused={paused} />}
    </Page>
  );
}
