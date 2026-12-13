import React, { useState } from 'react';
import { Badge, Button, Card, CardHeader, Checkbox, Input, Radio, RadioGroup, Spinner, Text, Tooltip, tokens, Field } from '@fluentui/react-components';
import { ArrowSyncRegular, ArrowRightRegular, ShieldErrorRegular, DeleteRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Loading, Mono, Page, SelectField, SimpleDialog, useAsync, useUi } from '../components/common.tsx';

const ROLE_HELP: Record<string, string> = {
  schema: 'Forest-wide. Needed only to change the schema (e.g. adding Exchange). Rarely used.',
  naming: 'Forest-wide. Needed to add or remove domains and application partitions.',
  rid: 'Hands out blocks of IDs to DCs for new users, groups and computers. If it is down, DCs eventually can\'t create objects.',
  pdc: 'Password changes and lockouts are processed here first, it is the time source for the domain, and the default target for Group Policy editing.',
  infrastructure: 'Keeps references to objects in other domains up to date.',
  domaindns: 'Owns the DomainDnsZones partition (AD-integrated DNS for this domain).',
  forestdns: 'Owns the ForestDnsZones partition (forest-wide DNS such as _msdcs).',
};
const STEP_STATE: Record<string, { icon: string; color: string }> = { ok: { icon: '✔️', color: 'success' }, warn: { icon: '⚠️', color: 'warning' }, fail: { icon: '❌', color: 'danger' } };

interface Check {
  id: string;
  name: string;
  state: 'ok' | 'warn' | 'fail';
  blocking?: boolean;
  detail: string;
  advice?: string;
}

interface RoleDc {
  name: string;
  host: string;
  site: string;
  reachable: boolean;
  error?: string;
  gc?: boolean;
  rodc?: boolean;
  ssh?: boolean;
  type?: string;
  configured?: boolean;
  roles: string[];
}

interface Holder {
  role: string;
  label: string;
  scope: string;
  server?: string;
  deleted?: boolean;
  conflict?: string[];
  settling?: string[];
}

interface Preflight {
  checks: Check[];
  moving: string[];
  target: { name: string };
  can_proceed: boolean;
  needs_force?: boolean;
}

interface MoveResult {
  ok: boolean;
  target: { name: string };
  steps: { role: string; label: string; method: string; ok: boolean; error?: string }[];
  default_set?: boolean;
  after: string[];
}

function Checks({ pf }: { pf: Preflight }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {pf.checks.map((c) => (
        <div key={c.id} style={{ display: 'grid', gridTemplateColumns: '24px 1fr', gap: 8 }}>
          <span>{STEP_STATE[c.state].icon}</span>
          <div>
            <Text weight="semibold">{c.name}</Text>{c.state === 'fail' && c.blocking && <Badge size="small" color="danger" style={{ marginLeft: 6 }}>blocks</Badge>}
            <Text block size={200}>{c.detail}</Text>
            {c.advice && <Text block size={200} style={{ color: c.state === 'ok' ? tokens.colorNeutralForeground3 : tokens.colorPaletteRedForeground1 }}>→ {c.advice}</Text>}
          </div>
        </div>
      ))}
    </div>
  );
}

function DeadDcCard({ dcs, onDone }: { dcs: RoleDc[]; onDone: () => void }) {
  const offline = dcs.filter((d) => !d.reachable);
  const vias = dcs.filter((d) => d.reachable && d.ssh && d.type !== 'windows');
  const [dead, setDead] = useState('');
  const [via, setVia] = useState('');
  const [confirmName, setConfirmName] = useState('');
  const [busy, setBusy] = useState(false);
  const [out, setOut] = useState<string | null>(null);
  const { notify } = useUi();
  if (!offline.length) return null;
  const d = offline.find((x) => x.name === dead);
  const run = async () => {
    setBusy(true);
    try { const r = await api.post<{ output: string }>('/api/roles/remove-dead-dc', { dead, via, confirm: confirmName }); setOut(r.output); notify.success(`${dead} removed`); onDone(); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  return (
    <Card>
      <CardHeader header={<Text weight="semibold">Remove a DC that is gone for good</Text>}
        description="Deletes a dead DC's server object, NTDS settings, computer account, DNS records and connections (samba-tool domain demote --remove-other-dead-server, run on a healthy DC over SSH). Move or seize its roles first." />
      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
        <SelectField label="Dead DC" value={dead} onChange={setDead} options={offline.map((x) => ({ value: x.name, label: `${x.name}${x.roles.length ? ' (still holds roles)' : ''}` }))} />
        <SelectField label="Run on" value={via} onChange={setVia} options={vias.map((x) => ({ value: x.host, label: x.name }))} />
        <Field label={`Type ${dead || 'the DC name'} to confirm`}><Input value={confirmName} onChange={(e) => setConfirmName(e.target.value)} /></Field>
        <Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <DeleteRegular />}
          disabled={busy || !d || !via || d.roles.length > 0 || confirmName.toLowerCase() !== dead.toLowerCase()} onClick={run}>{busy ? 'Removing…' : 'Remove dead DC'}</Button>
      </div>
      {d && d.roles.length > 0 && <Info intent="warning">{d.name} still holds roles. Seize them onto a healthy DC above first.</Info>}
      {!vias.length && <Info intent="warning">Needs a healthy Samba DC with SSH configured (Settings &gt; Domain controllers). On Windows use ntdsutil metadata cleanup.</Info>}
      {out && <Mono maxHeight={240}>{out}</Mono>}
    </Card>
  );
}

export default function RoleMigration() {
  const ov = useAsync(() => api.get<{ dcs: RoleDc[]; holders: Holder[] }>('/api/roles/overview'), []);
  const [target, setTarget] = useState('');
  const [roles, setRoles] = useState(['schema', 'naming', 'rid', 'pdc', 'infrastructure', 'domaindns', 'forestdns']);
  const [mode, setMode] = useState('transfer');
  const [pf, setPf] = useState<Preflight | null>(null);
  const [checking, setChecking] = useState(false);
  const [moving, setMoving] = useState(false);
  const [confirmName, setConfirmName] = useState('');
  const [makeDefault, setMakeDefault] = useState(true);
  const [ackWarnings, setAckWarnings] = useState(false);
  const [result, setResult] = useState<MoveResult | null>(null);
  const [error, setError] = useState<unknown>(null);
  const data = ov.data;
  const dcs = data?.dcs || [];
  const tgt = dcs.find((d) => d.host === target);
  const reset = () => { setPf(null); setAckWarnings(false); setConfirmName(''); setError(null); };

  const check = async () => {
    setChecking(true); setError(null); setPf(null);
    try { setPf(await api.post<Preflight>('/api/roles/preflight', { target, roles, mode })); } catch (e) { setError(e); } finally { setChecking(false); }
  };
  const go = async () => {
    setMoving(true); setError(null);
    try {
      const r = await api.post<MoveResult>('/api/roles/move', { target, roles, mode, force: ackWarnings, confirm: confirmName, make_default: makeDefault });
      setResult(r); setPf(null); ov.reload();
    } catch (e) { setError(e); } finally { setMoving(false); }
  };

  return (
    <Page title="Role migration" description="Move the operations master (FSMO) roles to another domain controller: before maintenance, when retiring a DC, or to recover from a DC that died."
      commands={[{ label: 'Refresh', icon: <ArrowSyncRegular />, onClick: ov.reload }]}>
      <ErrorBar error={ov.error} />
      {ov.loading && !data && <Loading label="Asking every DC who holds which role…" />}
      {data && (
        <>
          <Card>
            <CardHeader header={<Text weight="semibold">Who holds what</Text>} description="Read from every reachable DC; a DC's own claim wins over another DC's not-yet-replicated view." />
            <DataTable compact rows={data.holders} getKey={(r) => r.role}
              columns={[
                { key: 'label', label: 'Role', render: (r) => <Tooltip content={ROLE_HELP[r.role]} relationship="label"><span>{r.label} <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>({r.scope})</Text></span></Tooltip> },
                { key: 'server', label: 'Held by', render: (r) => <span>{r.server || '—'}{r.deleted && <Badge color="danger" style={{ marginLeft: 6 }}>deleted DC</Badge>}</span> },
                { key: 'state', label: '', render: (r) => (r.conflict ? <Badge color="danger">Claimed by {r.conflict.join(' and ')}</Badge>
                  : r.settling ? <Badge color="warning">Replicating ({r.settling.join(' → ')})</Badge> : null) },
              ]} />
            <DataTable compact rows={dcs} getKey={(r) => r.host}
              columns={[
                { key: 'name', label: 'Domain controller' }, { key: 'site', label: 'Site' },
                { key: 'reachable', label: 'Status', render: (r) => (r.reachable ? <Badge appearance="tint" color="success">Online</Badge> : <Tooltip content={r.error || ''} relationship="label"><Badge appearance="tint" color="danger">Unreachable</Badge></Tooltip>) },
                { key: 'gc', label: 'GC', render: (r) => (r.gc ? 'Yes' : '') },
                { key: 'roles', label: 'Roles', render: (r) => r.roles.length || '' },
              ]} />
          </Card>

          <Card>
            <CardHeader header={<Text weight="semibold">1. Choose the new holder and the roles</Text>} />
            <div style={{ display: 'flex', gap: 24, flexWrap: 'wrap', alignItems: 'flex-start' }}>
              <SelectField label="Move roles to" value={target} onChange={(v) => { setTarget(v); reset(); }}
                options={dcs.filter((d) => !d.rodc).map((d) => ({ value: d.host, label: `${d.name}${d.reachable ? '' : ' (unreachable)'}${d.roles.length ? ` · holds ${d.roles.length}` : ''}` }))} />
              <Field label="How">
                <RadioGroup value={mode} onChange={(_, d) => { setMode(d.value); reset(); }}>
                  <Radio value="transfer" label="Transfer: the current holder is online (normal, safe)" />
                  <Radio value="seize" label="Seize: the current holder is dead and will never come back" />
                </RadioGroup>
              </Field>
              <Field label="Roles">
                <div style={{ display: 'flex', flexDirection: 'column' }}>
                  {data.holders.map((h) => (
                    <Checkbox key={h.role} checked={roles.includes(h.role)} label={`${h.label} (now ${h.server || '—'})`}
                      onChange={(_, d) => { setRoles(!!d.checked ? [...roles, h.role] : roles.filter((r) => r !== h.role)); reset(); }} />
                  ))}
                </div>
              </Field>
            </div>
            {mode === 'seize' && <Info intent="error" title="Seizing is a one-way door">The old holder must be powered off for good. If it ever reconnects, two DCs will believe they own the same roles; wipe and rebuild it instead.</Info>}
            <div><Button appearance="primary" icon={checking ? <Spinner size="extra-tiny" /> : <ShieldErrorRegular />} disabled={!target || !roles.length || checking} onClick={check}>{checking ? 'Checking…' : 'Run pre-flight checks'}</Button></div>
          </Card>

          {pf && (
            <Card>
              <CardHeader header={<Text weight="semibold">2. Pre-flight checks</Text>}
                description={pf.moving.length ? `${pf.moving.length} role(s) will move to ${pf.target.name}.` : `${pf.target.name} already holds the selected roles.`} />
              <Checks pf={pf} />
              {pf.can_proceed && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 8 }}>
                  <Text weight="semibold">3. Confirm</Text>
                  {pf.needs_force && <Checkbox checked={ackWarnings} onChange={(_, d) => setAckWarnings(!!d.checked)} label="I've read the warnings above and want to continue" />}
                  {mode === 'seize' && <Field label={`Type ${pf.target.name} to confirm the seize`}><Input value={confirmName} onChange={(e) => setConfirmName(e.target.value)} style={{ maxWidth: 240 }} /></Field>}
                  {tgt?.configured && <Checkbox checked={makeDefault} onChange={(_, d) => setMakeDefault(!!d.checked)} label={`Make ${pf.target.name} this console's default sign-in DC afterwards`} />}
                  <div>
                    <Button appearance="primary" icon={moving ? <Spinner size="extra-tiny" /> : <ArrowRightRegular />}
                      disabled={moving || (pf.needs_force && !ackWarnings) || (mode === 'seize' && confirmName.toLowerCase() !== pf.target.name.toLowerCase())}
                      onClick={go}>{moving ? `Moving roles to ${pf.target.name}…` : `${mode === 'seize' ? 'Seize' : 'Transfer'} ${pf.moving.length} role(s) to ${pf.target.name}`}</Button>
                  </div>
                </div>
              )}
              {!pf.can_proceed && pf.moving.length > 0 && <Info intent="error">Fix the blocking problems above, then run the checks again.</Info>}
            </Card>
          )}
          <ErrorBar error={error} />
          <DeadDcCard dcs={dcs} onDone={ov.reload} />
        </>
      )}
      {result && (
        <SimpleDialog open wide title={result.ok ? `Roles moved to ${result.target.name}` : 'Role move finished with problems'} onClose={() => setResult(null)}>
          <DataTable compact rows={result.steps} getKey={(r) => r.role}
            columns={[
              { key: 'label', label: 'Role' },
              { key: 'method', label: 'How', render: (r) => (r.method === 'seize' ? 'Seized' : 'Transferred') },
              { key: 'ok', label: 'Result', render: (r) => (r.ok ? <Badge appearance="tint" color="success">Verified on {result.target.name}</Badge> : <Badge appearance="tint" color="danger">Failed</Badge>) },
              { key: 'error', label: 'Error', render: (r) => <span style={{ color: tokens.colorPaletteRedForeground1 }}>{r.error || ''}</span> },
            ]} />
          {result.default_set && <Text>{result.target.name} is now this console's default sign-in DC.</Text>}
          <Text weight="semibold">Next steps</Text>
          <ul style={{ margin: 0, paddingLeft: 18 }}>{result.after.map((a) => <li key={a} style={{ marginBottom: 4 }}>{a}</li>)}</ul>
          <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Other DCs learn about the change through replication; the table may show "Replicating" for a few minutes.</Text>
        </SimpleDialog>
      )}
    </Page>
  );
}
