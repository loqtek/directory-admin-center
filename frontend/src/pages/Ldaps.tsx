import React, { useEffect, useState } from 'react';
import { Badge, Button, Card, CardHeader, Checkbox, Field, Spinner, Text, Textarea, tokens } from '@fluentui/react-components';
import { ArrowDownloadRegular, CheckmarkCircleRegular, DismissCircleRegular, ShieldCheckmarkRegular, ShieldKeyholeRegular, WarningRegular } from '@fluentui/react-icons';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../App.tsx';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Mono, SelectField, SimpleDialog, TextField, errorText, useAsync } from '../components/common.tsx';
import { CertSummary } from '../components/TlsSettings.tsx';
import { fmtDate } from '../util.ts';
import type { CertInfo } from '../types.ts';
import type { PkiCa, PkiOverview } from './Certificates.tsx';

/** One DC in /api/pki/ldaps: the certificate it serves now, judged the way a client would. */
interface LdapsDc {
  id: number;
  name: string;
  host: string;
  port: number;
  domain: string;
  type: string;
  ssh: boolean;
  verified: boolean;
  state: string;
  detail: string;
  cert: CertInfo | null;
  cert_id: number | null;
  ca_id?: number;
}

type StepState = 'ok' | 'warn' | 'fail';

interface Check {
  steps: { label: string; state: StepState; detail: string }[];
  names: string[];
  fqdn: string;
  restarts: boolean;
  ready: boolean;
}

interface SetupResult {
  restarted: boolean;
  not_after: string;
  steps: string[];
  warnings: string[];
}

/** Where one DC is in the setup dialog. */
interface Progress {
  check?: Check;
  checkError?: unknown;
  running?: boolean;
  result?: SetupResult;
  error?: unknown;
}

const col: React.CSSProperties = { display: 'flex', flexDirection: 'column', gap: 12 };
const grid: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', gap: 12, alignItems: 'start' };
const lines = (t: string) => t.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

type BadgeColor = 'success' | 'warning' | 'danger' | 'informative';
const STATE: Record<string, [BadgeColor, string]> = {
  valid: ['success', 'Valid'], default: ['warning', 'Samba\'s own'], self_signed: ['warning', 'Self-signed'], unknown_ca: ['warning', 'Unknown CA'],
  incomplete: ['warning', 'Incomplete chain'], wrong_name: ['danger', 'Wrong name'], expired: ['danger', 'Expired'], revoked: ['danger', 'Revoked'],
  unreachable: ['danger', 'No LDAPS'], error: ['danger', 'Error'],
};
const ICON: Record<StepState, React.ReactElement> = {
  ok: <CheckmarkCircleRegular style={{ color: tokens.colorPaletteGreenForeground1, flexShrink: 0, marginTop: 2 }} />,
  warn: <WarningRegular style={{ color: tokens.colorPaletteDarkOrangeForeground1, flexShrink: 0, marginTop: 2 }} />,
  fail: <DismissCircleRegular style={{ color: tokens.colorPaletteRedForeground1, flexShrink: 0, marginTop: 2 }} />,
};

function StepLine({ state, label, children }: { state: StepState; label?: string; children: React.ReactNode }) {
  return <div style={{ display: 'flex', gap: 8 }}>{ICON[state]}<Text style={{ minWidth: 0, overflowWrap: 'anywhere' }}>{label && <b>{label}: </b>}{children}</Text></div>;
}

// ================================================================== guided setup
function SetupDialog({ o, dcs, preselect, onClose, onPublish }: {
  o: PkiOverview; dcs: LdapsDc[]; preselect: number[]; onClose: () => void; onPublish: (ca: PkiCa) => void;
}) {
  const { me } = useAuth();
  const can = (p: string) => (me.permissions || []).includes(p);
  const issuers = o.cas.filter((c) => c.can_issue);
  const usable = dcs.filter((d) => d.type !== 'windows' && d.ssh);
  const current = usable.find((d) => preselect.includes(d.id))?.ca_id;
  const [picked, setPicked] = useState<number[]>(preselect);
  const [caId, setCaId] = useState<number>((issuers.find((c) => c.id === current) || issuers.find((c) => c.kind === 'intermediate') || issuers[0]).id);
  const [key, setKey] = useState('rsa3072');
  const [days, setDays] = useState('397');
  // Names added last time (an alias, a load balancer) stay when renewing
  const [extra, setExtra] = useState(() => [...new Set(usable.filter((d) => preselect.includes(d.id) && d.cert_id)
    .flatMap((d) => (d.cert?.sans || []).filter((n) => n !== d.cert!.common_name && n !== d.host.toLowerCase() && n !== d.domain.toLowerCase())))].join('\n'));
  const [verify, setVerify] = useState(can('settings.manage'));
  const [step, setStep] = useState<'choose' | 'check' | 'run'>('choose');
  const [prog, setProg] = useState<Record<number, Progress>>({});
  const [busy, setBusy] = useState(false);
  const put = (id: number, p: Progress) => setProg((x) => ({ ...x, [id]: { ...x[id], ...p } }));
  const ca = o.cas.find((c) => c.id === caId)!;
  let root = ca;
  for (let up = o.cas.find((c) => c.id === root.parent_id); up; up = o.cas.find((c) => c.id === root.parent_id)) root = up;
  const chosen = usable.filter((d) => picked.includes(d.id));
  const ready = chosen.filter((d) => prog[d.id]?.check?.ready);

  const check = async () => {
    setStep('check'); setProg({}); setBusy(true);
    await Promise.all(chosen.map(async (d) => {
      try { put(d.id, { check: await api.post<Check>('/api/pki/ldaps/check', { dc_id: d.id, ca_id: caId }) }); } catch (e) { put(d.id, { checkError: e }); }
    }));
    setBusy(false);
  };
  // One DC at a time, stopping at the first problem, so the domain always keeps DCs that answer
  const run = async () => {
    setStep('run'); setBusy(true);
    for (const d of ready) {
      put(d.id, { running: true });
      try {
        const r = await api.post<SetupResult>('/api/pki/ldaps/setup', { dc_id: d.id, ca_id: caId, names: [...prog[d.id].check!.names, ...lines(extra)], key, days: Number(days) || 397, verify });
        put(d.id, { running: false, result: r });
      } catch (e) { put(d.id, { running: false, error: e }); break; }
    }
    setBusy(false);
  };
  const doneDcs = ready.filter((d) => prog[d.id]?.result);
  const sampleDc = doneDcs.find((d) => prog[d.id].result!.restarted) || doneDcs[0];
  const sample = sampleDc && prog[sampleDc.id].check!.fqdn;
  const rootFile = `${root.name.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[-.]+|[-.]+$/g, '').slice(0, 60)}.crt`;

  return (
    <SimpleDialog open wide title={{ choose: 'Set up LDAPS certificates', check: 'Check before changing anything', run: busy ? 'Setting up…' : 'LDAPS setup' }[step]}
      onClose={() => { if (!busy) onClose(); }}
      actions={<>
        {step === 'choose' && <Button appearance="primary" disabled={!chosen.length} onClick={check}>Next</Button>}
        {step === 'check' && <Button disabled={busy} onClick={() => setStep('choose')}>Back</Button>}
        {step === 'check' && <Button appearance="primary" icon={<ShieldKeyholeRegular />} disabled={busy || !ready.length} onClick={run}>{`Install on ${ready.length === 1 ? ready[0].name : `${ready.length} DCs`}`}</Button>}
        {step !== 'check' && <Button disabled={busy} onClick={onClose}>{step === 'run' ? 'Close' : 'Cancel'}</Button>}
      </>}>
      {step === 'choose' && (
        <>
          <Text>Gives each Samba DC a certificate from your own CA, so clients can connect over LDAPS without ignoring certificate errors.</Text>
          <Field label="Domain controllers">
            <div>
              {usable.map((d) => <div key={d.id}><Checkbox checked={picked.includes(d.id)} label={`${d.name} (${d.host})`} onChange={(_, x) => setPicked((p) => (x.checked ? [...p, d.id] : p.filter((i) => i !== d.id)))} /></div>)}
            </div>
          </Field>
          <div style={grid}>
            <SelectField label="Issued by" value={String(caId)} onChange={(x) => setCaId(Number(x))} options={issuers.map((c) => ({ value: String(c.id), label: c.name }))} />
            <SelectField label="Key" value={key} onChange={setKey} options={o.key_types.map((k) => ({ value: k.id, label: k.label }))} hint="RSA works with every LDAP client" />
            <TextField label="Valid for (days)" type="number" value={days} onChange={setDays} />
          </div>
          <Field label="Extra names (optional)" hint="The DC's own name and the domain name are included. Add other names clients use, such as an alias or a load balancer, one per line">
            <Textarea rows={2} value={extra} onChange={(e) => setExtra(e.target.value)} placeholder="ldap.example.com" />
          </Field>
          {can('settings.manage') && <Checkbox checked={verify} onChange={(_, d) => setVerify(!!d.checked)} label="This console verifies the DC's certificate from now on" />}
        </>
      )}
      {step === 'check' && (
        <>
          {chosen.map((d) => {
            const p = prog[d.id] || {};
            return (
              <Card key={d.id}>
                <CardHeader header={<Text weight="semibold">{d.name}</Text>} description={d.host} />
                {!p.check && !p.checkError && <Spinner size="tiny" label="Looking at the server…" labelPosition="after" style={{ justifyContent: 'flex-start' }} />}
                <ErrorBar error={p.checkError} />
                {p.check?.steps.map((s) => <StepLine key={s.label} state={s.state} label={s.label}>{s.detail}</StepLine>)}
              </Card>
            );
          })}
          {!busy && ready.length > 0 && <Info>The DCs are done one at a time. If Samba doesn't come back with the new certificate, the old files are put back and the rest is left alone.</Info>}
          {!busy && ready.length > 0 && ready.length < chosen.length && <Info intent="warning">DCs with a problem are skipped.</Info>}
        </>
      )}
      {step === 'run' && (
        <>
          {ready.map((d) => {
            const p = prog[d.id] || {};
            return (
              <Card key={d.id}>
                <CardHeader header={<Text weight="semibold">{d.name}</Text>} description={p.result ? `Until ${fmtDate(p.result.not_after, false)}` : d.host} />
                {p.running && <Spinner size="tiny" label="Installing the certificate and restarting Samba. This can take a minute." labelPosition="after" style={{ justifyContent: 'flex-start' }} />}
                {p.result?.steps.map((s) => <StepLine key={s} state="ok">{s}</StepLine>)}
                {p.result?.warnings.map((s) => <StepLine key={s} state="warn">{s}</StepLine>)}
                {!!p.error && <StepLine state="fail">{errorText(p.error)}</StepLine>}
                {!p.running && !p.result && !p.error && <Text style={{ color: tokens.colorNeutralForeground3 }}>{busy ? 'Waiting' : 'Not started, because of the problem above'}</Text>}
              </Card>
            );
          })}
          {!busy && doneDcs.length > 0 && (
            <Card>
              <CardHeader header={<Text weight="semibold">Next: clients have to trust {root.name}</Text>} description="Once per client, not per DC. They then accept every DC you set up with this CA." />
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {o.can_manage && <Button size="small" icon={<ShieldCheckmarkRegular />} onClick={() => onPublish(ca)}>Trust it on domain computers…</Button>}
                <Button size="small" icon={<ArrowDownloadRegular />} onClick={() => { window.location.href = `/api/pki/cas/${root.id}/download`; }}>Root CA for other clients (.crt)</Button>
              </div>
              <Text>To test from a Linux client with that file:</Text>
              <Mono>{`openssl s_client -connect ${sample}:636 -CAfile ${rootFile} -verify_hostname ${sample} </dev/null 2>/dev/null | grep 'Verify return code'`}</Mono>
            </Card>
          )}
        </>
      )}
    </SimpleDialog>
  );
}

// ================================================================== tab
export default function Ldaps({ o, reload, onPublish }: { o: PkiOverview; reload: () => void; onPublish: (ca: PkiCa) => void }) {
  const q = useAsync(() => api.get<{ dcs: LdapsDc[] }>('/api/pki/ldaps'), []);
  const { me } = useAuth();
  const nav = useNavigate();
  const [setup, setSetup] = useState<number[] | null>(null);
  const [detail, setDetail] = useState<LdapsDc | null>(null);
  useEffect(() => { q.reload(); }, [o]); // eslint-disable-line react-hooks/exhaustive-deps
  const dcs = q.data?.dcs || [];
  const allowed = o.can_issue && (me.permissions || []).includes('dcs.manage');
  const canIssue = o.cas.some((c) => c.can_issue);
  const usable = (d: LdapsDc) => d.type !== 'windows' && d.ssh;
  const soon = (d: LdapsDc) => d.state === 'valid' && !!d.cert && d.cert.days_left < 30;
  const needs = dcs.filter((d) => usable(d) && (d.state !== 'valid' || soon(d)));
  return (
    <div style={col}>
      {allowed && (
        <div><Button appearance="primary" icon={<ShieldKeyholeRegular />} disabled={!canIssue || !dcs.some(usable)}
          onClick={() => setSetup((needs.length ? needs : dcs.filter(usable)).map((d) => d.id))}>Set up LDAPS</Button></div>
      )}
      {allowed && !canIssue && (
        <Info title="You need a CA that can issue">
          Import your root CA and your intermediate CA with its private key, or create new ones. <Button size="small" onClick={() => nav('/certificates/authorities')}>Go to Authorities</Button>
        </Info>
      )}
      <ErrorBar error={q.error} />
      <DataTable rows={q.data?.dcs} loading={q.loading && !q.data} getKey={(r) => r.id} onOpen={setDetail} empty="No domain controllers"
        columns={[
          { key: 'name', label: 'Domain controller', primary: true, render: (r) => <span>{r.name}<Text size={200} block style={{ color: tokens.colorNeutralForeground3 }}>{r.host}:{r.port}</Text></span> },
          { key: 'state', label: 'Certificate', render: (r) => { const [c, l] = soon(r) ? ['warning' as const, 'Expires soon'] : STATE[r.state] || ['informative' as const, r.state]; return <Badge appearance="tint" color={c}>{l}</Badge>; } },
          { key: 'issuer', label: 'Issued by', render: (r) => (r.cert ? /CN=([^,]+)/.exec(r.cert.issuer)?.[1] || r.cert.issuer : '') },
          { key: 'expires', label: 'Expires', render: (r) => (r.cert ? fmtDate(r.cert.not_after, false) : '') },
          { key: 'verified', label: 'Console checks it', render: (r) => (r.verified ? 'Yes' : 'No') },
          { key: 'x', label: '', render: (r) => (!allowed ? null
            : r.type === 'windows' ? <Text size={200}>Windows: import a PFX</Text>
              : !r.ssh ? <Button size="small" onClick={() => nav('/settings')}>Set up SSH first</Button>
                : <Button size="small" disabled={!canIssue} onClick={() => setSetup([r.id])}>{r.cert_id ? 'Renew' : 'Set up'}</Button>) },
        ]} />
      {setup && <SetupDialog o={o} dcs={dcs} preselect={setup} onPublish={onPublish} onClose={() => { setSetup(null); q.reload(); reload(); }} />}
      {detail && (
        <SimpleDialog open wide title={`LDAPS on ${detail.name}`} onClose={() => setDetail(null)} actions={<Button onClick={() => setDetail(null)}>Close</Button>}>
          <Info intent={STATE[detail.state]?.[0] === 'success' ? 'success' : 'warning'} title={STATE[detail.state]?.[1] || detail.state}>{detail.detail}</Info>
          {detail.cert && <CertSummary c={detail.cert} />}
        </SimpleDialog>
      )}
    </div>
  );
}
