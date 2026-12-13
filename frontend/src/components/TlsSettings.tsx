import React, { useEffect, useRef, useState } from 'react';
import { Badge, Button, Card, CardHeader, Field, Input, Radio, RadioGroup, Tab, TabList, Text, Textarea, tokens } from '@fluentui/react-components';
import { ArrowDownloadRegular, ArrowSyncRegular, CheckmarkRegular, DocumentArrowUpRegular, SaveRegular, ShieldCheckmarkRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { ErrorBar, Info, KeyValues, Loading, useAsync, useUi } from './common.tsx';
import { fmtDate } from '../util.ts';
import { CaImport, CaWizard } from '../pages/Certificates.tsx';
import type { PkiCa, PkiOverview } from '../pages/Certificates.tsx';
import type { FieldProps } from '@fluentui/react-components';
import type { CertInfo } from '../types.ts';

const MODE: Record<string, { label: string; color: 'success' | 'brand' | 'warning' | 'informative' }> = {
  issued: { label: 'Issued by your CA', color: 'success' },
  uploaded: { label: 'Uploaded certificate', color: 'brand' },
  self_signed: { label: 'Self-signed', color: 'warning' },
};

// Read a file as PEM text, or as "base64:<bytes>" for DER/PFX.
function readFile(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onerror = () => reject(r.error);
    r.onload = () => {
      const bytes = new Uint8Array(r.result as ArrayBuffer);
      const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      if (text.includes('-----BEGIN')) return resolve(text);
      let bin = '';
      for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      resolve(`base64:${btoa(bin)}`);
    };
    r.readAsArrayBuffer(file);
  });
}

export function PemInput({ label, hint, value, onChange, accept = '.pem,.crt,.cer,.der,.key', secret, required }: {
  label: FieldProps['label']; hint?: FieldProps['hint']; value: string; onChange: (v: string) => void;
  accept?: string; secret?: boolean; required?: boolean;
}) {
  const ref = useRef<HTMLInputElement>(null);
  const binary = value?.startsWith('base64:');
  return (
    <Field label={label} hint={hint} required={required}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
        {binary ? (
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <Badge appearance="tint" color="informative">Binary file loaded</Badge>
            <Button size="small" onClick={() => onChange('')}>Clear</Button>
          </div>
        ) : (
          <Textarea value={value} onChange={(e) => onChange(e.target.value)} rows={secret ? 3 : 4} resize="vertical"
            placeholder={secret ? '-----BEGIN PRIVATE KEY-----' : '-----BEGIN CERTIFICATE-----'}
            textarea={{ spellCheck: false, autoComplete: 'off', style: { fontFamily: 'Cascadia Code, Consolas, monospace', fontSize: 11 } }} />
        )}
        <div>
          <Button size="small" icon={<DocumentArrowUpRegular />} onClick={() => ref.current?.click()}>Load file…</Button>
          <input ref={ref} type="file" accept={accept} hidden onChange={async (e) => { const f = e.target.files?.[0]; if (f) onChange(await readFile(f)); e.target.value = ''; }} />
        </div>
      </div>
    </Field>
  );
}

export function CertSummary({ c, title }: { c: CertInfo | null | undefined; title?: string }) {
  if (!c) return null;
  const days = c.days_left;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      {title && <Text weight="semibold">{title}</Text>}
      <KeyValues items={[
        ['Subject', c.subject],
        c.sans?.length ? ['Names (SAN)', c.sans.join(', ')] : null,
        ['Issued by', c.self_signed ? 'Itself (self-signed)' : c.issuer],
        ['Valid', <span key="v">{fmtDate(c.not_before, false)} – {fmtDate(c.not_after, false)}{' '}
          <Badge appearance="tint" color={c.expired ? 'danger' : days < 30 ? 'warning' : 'success'}>{c.expired ? 'expired' : `${days} days left`}</Badge></span>],
        ['Key', c.key],
        c.is_ca ? ['CA', `Yes${c.path_length !== null && c.path_length !== undefined ? ` (pathlen ${c.path_length})` : ''}${c.name_constraints ? ` · name constraints: ${c.name_constraints.permitted.join(', ') || '—'}` : ''}`] : null,
        ['SHA-256', <code key="s" style={{ fontSize: 11, wordBreak: 'break-all' }}>{c.sha256}</code>],
        ['SHA-1 (thumbprint)', <code key="t" style={{ fontSize: 11 }}>{c.sha1.replace(/:/g, '')}</code>],
      ]} />
    </div>
  );
}

const EMPTY: CertFiles = { cert: '', key: '', key_password: '', chain: '', ca: '', pfx: '', pfx_password: '' };

interface CertFiles {
  cert: string; key: string; key_password: string; chain: string; ca: string; pfx: string; pfx_password: string;
}

interface CertCheck {
  issuer?: CertInfo;
  server?: CertInfo;
  root?: CertInfo;
  warnings?: string[];
}

function CertForm({ kind, hostnames, onDone }: { kind: 'issued' | 'uploaded'; hostnames: string[]; onDone: (warnings: string[]) => void }) {
  const [f, setF] = useState(EMPTY);
  const [fmt, setFmt] = useState('pem');
  const [check, setCheck] = useState<CertCheck | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { notify, confirm } = useUi();
  const set = (k: keyof CertFiles) => (v: string) => { setF((x) => ({ ...x, [k]: v })); setCheck(null); };
  const issued = kind === 'issued';
  const body = (dry: boolean) => {
    const b = { ...f, dry_run: dry, hostnames };
    if (fmt === 'pfx') { b.cert = ''; b.key = ''; b.key_password = ''; } else { b.pfx = ''; b.pfx_password = ''; }
    return b;
  };
  const url = issued ? '/api/settings/tls/issuer' : '/api/settings/tls/upload';
  const run = async (dry: boolean) => {
    setBusy(true); setError(null);
    try {
      const r = await api.post<CertCheck>(url, body(dry));
      if (dry) { setCheck(r); return; }
      setF(EMPTY); setCheck(null);
      notify.success(issued ? 'CA imported and a new certificate was issued' : 'Certificate installed',
        'New connections use it now. Reload the page if your browser shows a certificate prompt.');
      onDone(r.warnings || []);
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  const apply = async () => {
    if (!(await confirm({ title: issued ? 'Use this CA' : 'Install certificate', message: issued
      ? `The console will store the intermediate CA key (encrypted) and issue itself a certificate for: ${hostnames.join(', ')}. It renews automatically before expiry.`
      : 'The console will switch to this certificate immediately. Browsers that do not trust its issuer will show a warning.' }))) return;
    run(false);
  };
  const ready = fmt === 'pfx' ? !!f.pfx : !!(f.cert && f.key);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, maxWidth: 820 }}>
      {issued ? (
        <Info>
          Import your <b>root CA</b> certificate and an <b>intermediate (issuing) CA</b> with its private key. The console issues itself
          a server certificate for the names above, serves it with the intermediate, and renews it automatically. Computers that
          already trust your root CA (for example through Group Policy) trust the console with no warnings.
          <br /><b>Use a dedicated intermediate</b>, ideally with <code>pathlen:0</code> and name constraints limited to your domain. The key is
          encrypted with APP_SECRET_KEY and is never shown again.
        </Info>
      ) : (
        <Info>Upload a server certificate and its private key, plus the intermediate and root CA certificates so the chain can be verified and served.</Info>
      )}
      <RadioGroup layout="horizontal" value={fmt} onChange={(_, d) => { setFmt(d.value); setCheck(null); }}>
        <Radio value="pem" label="PEM / DER files" />
        <Radio value="pfx" label="PFX / P12 bundle" />
      </RadioGroup>
      {fmt === 'pfx' ? (
        <>
          <PemInput label={issued ? 'Intermediate CA bundle (.pfx / .p12, with private key)' : 'Certificate bundle (.pfx / .p12, with private key)'} required
            value={f.pfx} onChange={set('pfx')} accept=".pfx,.p12" />
          <Field label="PFX password"><Input type="password" autoComplete="new-password" value={f.pfx_password} onChange={(e) => set('pfx_password')(e.target.value)} /></Field>
        </>
      ) : (
        <>
          <PemInput label={issued ? 'Intermediate CA certificate' : 'Server certificate'} required value={f.cert} onChange={set('cert')}
            hint={issued ? undefined : 'May include the intermediate certificates after the server certificate.'} />
          <PemInput label={issued ? 'Intermediate CA private key' : 'Private key'} required secret value={f.key} onChange={set('key')} />
          <Field label="Private key password (if encrypted)"><Input type="password" autoComplete="new-password" value={f.key_password} onChange={(e) => set('key_password')(e.target.value)} /></Field>
        </>
      )}
      <PemInput label={issued ? 'Additional intermediate CA certificate(s) (optional)' : 'Intermediate CA certificate(s)'} value={f.chain} onChange={set('chain')}
        hint={issued ? 'Only needed if there is more than one CA between your root and the issuing CA.' : 'Leave empty if the certificate field or PFX already contains them.'} />
      <PemInput label="Root CA certificate" value={f.ca} onChange={set('ca')} hint="Used to verify the chain and offered for download; it is not sent to browsers." />
      <ErrorBar error={error} />
      {check && (
        <Info intent={check.warnings?.length ? 'warning' : 'success'} title="Check passed">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 6 }}>
            <CertSummary c={check.issuer || check.server} title={issued ? 'Issuing CA' : 'Certificate'} />
            {check.root && <CertSummary c={check.root} title="Root CA" />}
            {check.warnings?.map((w) => <div key={w}>⚠ {w}</div>)}
          </div>
        </Info>
      )}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button icon={<CheckmarkRegular />} disabled={!ready || busy} onClick={() => run(true)}>Check</Button>
        <Button appearance="primary" icon={<ShieldCheckmarkRegular />} disabled={!ready || busy} onClick={apply}>
          {busy ? 'Working…' : issued ? 'Import CA & issue certificate' : 'Install certificate'}
        </Button>
      </div>
    </div>
  );
}

/** Issue the console's certificate from a CA: one already in Certificates, imported now, or created now. */
function FromCa({ hostnames, days, onDone }: { hostnames: string[]; days: number | string; onDone: (warnings: string[]) => void }) {
  const q = useAsync(() => api.get<PkiOverview>('/api/pki/overview'), []);
  const [dlg, setDlg] = useState<'import' | 'create' | null>(null);
  const [busy, setBusy] = useState<number | null>(null);
  const { notify, confirm } = useUi();
  const o = q.data;
  const use = async (ca: PkiCa) => {
    if (!(await confirm({ title: `Use ${ca.name}`, confirmLabel: 'Issue and use', message: `The console gives itself a certificate for ${hostnames.join(', ')} and renews it on its own.\n\nBrowsers that don't trust this CA yet will show a warning. You can make domain computers trust it in Certificates > Authorities.` }))) return;
    setBusy(ca.id);
    try { await api.post(`/api/pki/cas/${ca.id}/use-for-console`, { hostnames, validity_days: +days }); notify.success('Certificate issued and in use'); onDone([]); q.reload(); } catch (e) { notify.error(e); } finally { setBusy(null); }
  };
  if (!o) return q.error ? <ErrorBar error={q.error} /> : <Loading />;
  const added = (msg: string) => { setDlg(null); notify.success(msg); q.reload(); };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, maxWidth: 820 }}>
      <Text>Import the root CA and intermediate CA you already have, or create them now. The same CAs also issue your other certificates and can verify LDAPS (Certificates &gt; Authorities).</Text>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button icon={<DocumentArrowUpRegular />} disabled={!o.can_manage} onClick={() => setDlg('import')}>Import a CA and ICA</Button>
        <Button icon={<ShieldCheckmarkRegular />} disabled={!o.can_manage} onClick={() => setDlg('create')}>Create a CA and ICA</Button>
      </div>
      {o.cas.map((c) => (
        <Card key={c.id}>
          <CardHeader header={<Text weight="semibold">{c.name}</Text>} description={`${c.kind === 'root' ? 'Root CA' : 'Intermediate CA'} · ${c.cert.key} · until ${fmtDate(c.cert.not_after, false)}`}
            action={c.console ? <Badge appearance="tint" color="success">In use</Badge>
              : c.can_issue ? <Button size="small" appearance="primary" disabled={!!busy} onClick={() => use(c)}>{busy === c.id ? 'Working…' : 'Use for this console'}</Button>
                : <Badge appearance="outline">Trust only (no key)</Badge>} />
        </Card>
      ))}
      {dlg === 'import' && <CaImport onClose={() => setDlg(null)} onDone={() => added('CA imported. Choose the one to use below.')} />}
      {dlg === 'create' && <CaWizard overview={o} onClose={() => setDlg(null)} onDone={() => added('CA created. Choose the one to use below.')} />}
    </div>
  );
}

/** /api/settings/tls */
interface TlsState {
  mode: 'issued' | 'uploaded' | 'self_signed';
  hostnames: string[];
  validity_days: number;
  renew_days: number;
  renew_at_days?: number;
  warnings: string[];
  hot_reload: boolean;
  server: CertInfo;
  chain: CertInfo[];
  ca?: CertInfo;
  issuer: CertInfo[];
  issuer_key_stored?: boolean;
}

export default function TlsSettings() {
  const { data, loading, error, reload } = useAsync(() => api.get<TlsState>('/api/settings/tls'), []);
  const [tab, setTab] = useState<string | null>(null);
  const [names, setNames] = useState('');
  const [days, setDays] = useState<number | string>(90);
  const [renewDays, setRenewDays] = useState<number | string>(30);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const { notify, confirm } = useUi();
  useEffect(() => {
    if (!data) return;
    setNames(data.hostnames.join('\n')); setDays(data.validity_days); setRenewDays(data.renew_days);
    if (!tab) setTab(data.mode === 'issued' ? 'issued' : 'uploaded');
  }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const hostList = names.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
  const dl = (what: string) => { window.location.href = `/api/settings/tls/download?what=${what}`; };

  const saveNames = async () => {
    setBusy(true);
    try {
      await api.put('/api/settings/tls/settings', { hostnames: hostList, validity_days: +days, renew_days: +renewDays });
      notify.success(data?.mode === 'uploaded' ? 'Saved' : 'Saved and certificate re-issued'); reload();
    } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const renew = async () => {
    setBusy(true);
    try { await api.post('/api/settings/tls/renew'); notify.success('Certificate renewed'); reload(); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const selfSigned = async () => {
    if (!(await confirm({ title: 'Switch to a self-signed certificate', message: 'Browsers will show a certificate warning again. Any stored CA key is deleted.', danger: true }))) return;
    try { await api.post('/api/settings/tls/self-signed', { hostnames: hostList }); notify.success('Self-signed certificate generated'); setWarnings([]); reload(); } catch (e) { notify.error(e); }
  };

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBar error={error} />;
  if (!data) return null;
  const m = MODE[data.mode] || { label: data.mode, color: 'informative' };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <Card>
        <CardHeader header={<Text weight="semibold">Web console certificate</Text>}
          description={<Badge appearance="tint" color={m.color}>{m.label}</Badge>}
          action={<div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {data.mode !== 'uploaded' && <Button icon={<ArrowSyncRegular />} disabled={busy} onClick={renew}>Renew now</Button>}
            <Button icon={<ArrowDownloadRegular />} onClick={() => dl('server')}>Certificate</Button>
            {data.chain.length > 0 && <Button icon={<ArrowDownloadRegular />} onClick={() => dl('chain')}>Full chain</Button>}
            {data.ca && <Button icon={<ArrowDownloadRegular />} onClick={() => dl('ca')}>Root CA</Button>}
          </div>} />
        {[...data.warnings, ...warnings].map((w) => <Info key={w} intent="warning">{w}</Info>)}
        {!data.hot_reload && <Info intent="warning">Hot reload is not active (server started without app.run); restart the container to apply certificate changes.</Info>}
        <CertSummary c={data.server} />
        {data.chain.map((c) => <CertSummary key={c.sha256} c={c} title="Intermediate (sent to browsers)" />)}
        {data.ca && <CertSummary c={data.ca} title="Root CA" />}
        {data.mode === 'issued' && (
          <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>
            Issuing CA: {data.issuer[0]?.subject || '—'} · key {data.issuer_key_stored ? 'stored (encrypted)' : 'NOT available'} ·
            renews automatically {data.renew_at_days ?? data.renew_days} days before expiry.
          </Text>
        )}
      </Card>

      <Card>
        <CardHeader header={<Text weight="semibold">Names on the certificate</Text>}
          description="Every host name or IP address people use to reach the console. Browsers reject names that aren't listed." />
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, maxWidth: 820, alignItems: 'flex-start' }}>
          <Field label="Host names / IPs (one per line)" style={{ flex: '2 1 260px' }}>
            <Textarea rows={4} value={names} onChange={(e) => setNames(e.target.value)} disabled={data.mode === 'uploaded'} textarea={{ spellCheck: false }} />
          </Field>
          <Field label="Validity (days)" hint="Max 397" style={{ flex: '1 1 130px' }}><Input type="number" min={1} max={397} value={String(days)} onChange={(e) => setDays(e.target.value)} disabled={data.mode !== 'issued'} /></Field>
          <Field label="Renew before (days)" style={{ flex: '1 1 130px' }}><Input type="number" min={1} value={String(renewDays)} onChange={(e) => setRenewDays(e.target.value)} disabled={data.mode !== 'issued'} /></Field>
        </div>
        {data.mode === 'uploaded'
          ? <Text size={200}>An uploaded certificate's names are fixed. They are used as the defaults if you switch to issuing from your CA.</Text>
          : <div><Button appearance="primary" icon={<SaveRegular />} disabled={busy || !hostList.length} onClick={saveNames}>Save &amp; re-issue</Button></div>}
      </Card>

      <Card>
        <CardHeader header={<Text weight="semibold">Change certificate</Text>} />
        <TabList selectedValue={tab} onTabSelect={(_, d) => setTab(String(d.value))}>
          <Tab value="uploaded">Upload a certificate and key</Tab>
          <Tab value="issued">Use a CA (import or create)</Tab>
          <Tab value="self_signed">Self-signed</Tab>
        </TabList>
        {tab === 'issued' && <FromCa hostnames={hostList} days={days} onDone={(w) => { setWarnings(w); reload(); }} />}
        {tab === 'uploaded' && <CertForm key="u" kind="uploaded" hostnames={hostList} onDone={(w) => { setWarnings(w); reload(); }} />}
        {tab === 'self_signed' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxWidth: 820 }}>
            <Info>Generates a new self-signed certificate (not a CA) for the names above. Browsers will warn unless each computer trusts it.</Info>
            <div><Button onClick={selfSigned}>Generate self-signed certificate</Button></div>
          </div>
        )}
      </Card>
    </div>
  );
}
