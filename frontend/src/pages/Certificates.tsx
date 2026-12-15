import React, { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  Badge, Button, Card, CardHeader, Checkbox, Field, Menu, MenuDivider, MenuItem, MenuList, MenuPopover, MenuTrigger, Radio, RadioGroup, Spinner,
  Tab, TabList, Text, Textarea, tokens,
} from '@fluentui/react-components';
import {
  AddRegular, ArrowDownloadRegular, ArrowSyncRegular, ArrowUploadRegular, CertificateRegular, CheckmarkRegular, DismissRegular,
  DocumentAddRegular, MoreHorizontalRegular, ShieldCheckmarkRegular, ShieldKeyholeRegular,
} from '@fluentui/react-icons';
import { useAuth } from '../App.tsx';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, KeyValues, Loading, Mono, ObjectPicker, Page, SelectField, SimpleDialog, TextField, useAsync, useUi } from '../components/common.tsx';
import { CertSummary, PemInput } from '../components/TlsSettings.tsx';
import { dnName, fmtDate } from '../util.ts';
import Ldaps from './Ldaps.tsx';
import type { CertInfo, DcConfig } from '../types.ts';

// ------------------------------------------------------------------ API shapes
export interface PkiCa {
  id: number;
  name: string;
  kind: 'root' | 'intermediate';
  parent_id?: number | null;
  cert: CertInfo;
  can_issue: boolean;
  has_key: boolean;
  console?: boolean;
  ldaps_dcs: string[];
  issued: number;
  revoked: number;
}

interface Profile {
  id: string;
  label: string;
  description?: string;
  kind: 'host' | 'user' | 'name';
  days: number;
}

/** /api/pki/overview */
export interface PkiOverview {
  cas: PkiCa[];
  profiles: Profile[];
  key_types: { id: string; label: string }[];
  domains: string[];
  can_manage: boolean;
  can_issue: boolean;
  settings: { base_url?: string };
  pending: number;
  expiring: number;
}

interface CertRow {
  id: number;
  cn: string;
  sans: string[];
  serial: string;
  by: string;
  profile: string;
  status: string;
  not_after: string;
  ca: string;
}

interface CertDetail extends CertRow {
  has_key: boolean;
  revoked?: { at: string; by: string; reason: string };
  detail: CertInfo;
  owner?: string;
  pem: string;
}

interface CertRequest {
  id: number;
  by: string;
  cn: string;
  user_dn: string;
  sans: string[];
  profile: string;
  created: string;
  status: 'pending' | 'approved' | 'denied';
  reason?: string;
  cert_id?: number;
  csr?: string | boolean;
  key?: string;
  note?: string;
}

/** What the issue form edits; selects hold strings. */
interface IssueValues {
  profile: string;
  ca_id: number | undefined;
  key: string;
  days: number | string;
  cn: string;
  sans: string;
  user_dn: string;
  smartcard: boolean;
  dc?: string;
}

const grid: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', gap: 12, alignItems: 'start' };
const col: React.CSSProperties = { display: 'flex', flexDirection: 'column', gap: 12 };
const lines = (t: string) => (t || '').split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

export function saveBase64(filename: string, b64: string) {
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
  const a = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
const go = (url: string) => { window.location.href = url; };

type BadgeColor = 'success' | 'warning' | 'danger' | 'informative';
const STATUS: Record<string, [BadgeColor, string]> = { valid: ['success', 'Valid'], expiring: ['warning', 'Expires soon'], expired: ['danger', 'Expired'], revoked: ['danger', 'Revoked'], replaced: ['informative', 'Replaced'] };
const StatusTag = ({ s }: { s: string }) => { const [color, label] = STATUS[s] || ['informative', s]; return <Badge appearance="tint" color={color}>{label}</Badge>; };

// ================================================================== take a CA's private key out of the console
function KeyExportDialog({ ca, onClose, onDone }: { ca: PkiCa; onClose: () => void; onDone: () => void }) {
  const [pw, setPw] = useState('');
  const [again, setAgain] = useState('');
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const { notify } = useUi();
  const save = async () => {
    setBusy(true);
    try { const r = await api.post<{ filename: string; data: string }>(`/api/pki/cas/${ca.id}/export-key`, { password: pw }); saveBase64(r.filename, r.data); setSaved(true); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  const remove = async () => {
    try { await api.post(`/api/pki/cas/${ca.id}/remove-key`); notify.success('The key is no longer in the console'); onDone(); onClose(); } catch (e) { notify.error(e); }
  };
  return (
    <SimpleDialog open title={`Private key of ${ca.name}`} onClose={onClose} actions={<Button onClick={onClose}>Close</Button>}>
      <Text>Whoever holds this key can issue certificates your computers trust. Save an encrypted copy somewhere offline, such as a USB stick in a safe.</Text>
      <TextField label="Password for the file" type="password" value={pw} onChange={setPw} autoComplete="new-password" hint="At least 12 characters. Without it the file is useless, so write it down" />
      <TextField label="Password again" type="password" value={again} onChange={setAgain} autoComplete="new-password" />
      <div><Button appearance="primary" icon={<ArrowDownloadRegular />} disabled={busy || pw.length < 12 || pw !== again} onClick={save}>1. Save encrypted copy (.p12)</Button></div>
      {saved && (
        <>
          {ca.kind === 'root' && <Info>An intermediate CA keeps issuing without the root key. You only need the root key again to make another intermediate CA.</Info>}
          <div><Button onClick={remove}>2. I have the file: remove the key from the console</Button></div>
        </>
      )}
    </SimpleDialog>
  );
}

// ================================================================== create a root + intermediate CA
export function CaWizard({ overview, onClose, onDone }: { overview: PkiOverview; onClose: () => void; onDone: (r: unknown) => void }) {
  const signers = overview.cas.filter((c) => c.can_issue && c.cert.path_length !== 0);
  const [step, setStep] = useState(0);
  const [v, setV] = useState({
    mode: 'both', org: '', country: '', root_cn: '', root_key: 'ec384', root_years: 15, ica_cn: '', ica_key: 'ec384', ica_years: 5,
    parent_id: signers[0]?.id || null as number | null, limit: false, domains: overview.domains.join('\n'),
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const set = <K extends keyof typeof v>(k: K) => (x: (typeof v)[K]) => setV((p) => ({ ...p, [k]: x }));
  const hasRoot = v.mode !== 'intermediate';
  const hasIca = v.mode !== 'root';
  const keys = overview.key_types.map((k) => ({ value: k.id, label: k.label }));
  const rootName = v.root_cn || `${v.org || 'My organization'} Root CA`;
  const icaName = v.ica_cn || `${v.org || 'My organization'} Issuing CA`;
  const create = async () => {
    setBusy(true); setError(null);
    try {
      const r = await api.post('/api/pki/cas/create', {
        mode: v.mode, org: v.org, country: v.country, parent_id: v.parent_id,
        root: hasRoot ? { cn: rootName, key: v.root_key, years: Number(v.root_years) } : null,
        ica: hasIca ? { cn: icaName, key: v.ica_key, years: Number(v.ica_years) } : null,
        limit_domains: hasIca && v.limit ? lines(v.domains) : [],
      });
      onDone(r);
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open wide title={['Create a certificate authority', 'Names and keys', 'Check and create'][step]} onClose={onClose}
      actions={<>
        {step > 0 && <Button onClick={() => { setStep(step - 1); setError(null); }}>Back</Button>}
        {step < 2 && <Button appearance="primary" disabled={step === 0 && v.mode === 'intermediate' && !v.parent_id} onClick={() => setStep(step + 1)}>Next</Button>}
        {step === 2 && <Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <ShieldCheckmarkRegular />} disabled={busy} onClick={create}>Create</Button>}
      </>}>
      {step === 0 && (
        <>
          <Text>Your computers trust the <b>root CA</b>. The <b>intermediate CA</b> under it signs everyday certificates, so the root's key can be kept offline.</Text>
          <RadioGroup value={v.mode} onChange={(_, d) => set('mode')(d.value)}>
            <Radio value="both" label="A root CA and an intermediate CA (recommended)" />
            <Radio value="intermediate" disabled={!signers.length} label={signers.length ? 'An intermediate CA under one I already have' : 'An intermediate CA under one I already have (import or create a CA with its key first)'} />
            <Radio value="root" label="Only a root CA" />
          </RadioGroup>
          {v.mode === 'intermediate' && <SelectField label="Signed by" value={String(v.parent_id ?? '')} onChange={(x) => set('parent_id')(Number(x))} options={signers.map((c) => ({ value: String(c.id), label: c.name }))} />}
        </>
      )}
      {step === 1 && (
        <>
          <div style={grid}>
            <TextField label="Organization" value={v.org} onChange={set('org')} placeholder="Example Inc" />
            <TextField label="Country code (optional)" value={v.country} onChange={set('country')} placeholder="US" maxLength={2} />
          </div>
          {hasRoot && (
            <Card>
              <CardHeader header={<Text weight="semibold">Root CA</Text>} />
              <div style={grid}>
                <TextField label="Name" value={v.root_cn} onChange={set('root_cn')} placeholder={rootName} />
                <SelectField label="Key" value={v.root_key} onChange={set('root_key')} options={keys} />
                <TextField label="Valid for (years)" type="number" value={v.root_years} onChange={(x) => set('root_years')(Number(x))} />
              </div>
            </Card>
          )}
          {hasIca && (
            <Card>
              <CardHeader header={<Text weight="semibold">Intermediate CA</Text>} />
              <div style={grid}>
                <TextField label="Name" value={v.ica_cn} onChange={set('ica_cn')} placeholder={icaName} />
                <SelectField label="Key" value={v.ica_key} onChange={set('ica_key')} options={keys} />
                <TextField label="Valid for (years)" type="number" value={v.ica_years} onChange={(x) => set('ica_years')(Number(x))} />
              </div>
              <Checkbox label="Only allow it to certify names in my domains (safer)" checked={v.limit} onChange={(_, d) => set('limit')(!!d.checked)} />
              {v.limit && <Field label="Domains, one per line" hint="Certificates for other host names, or for IP addresses outside them, can't be issued"><Textarea rows={2} value={v.domains} onChange={(e) => set('domains')(e.target.value)} /></Field>}
            </Card>
          )}
          <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>ECDSA is smaller and faster. Choose RSA for old devices that don't know ECDSA (printers, Windows 7).</Text>
        </>
      )}
      {step === 2 && (
        <>
          <KeyValues items={[
            hasRoot && ['Root CA', `${rootName} · ${keys.find((k) => k.value === v.root_key)?.label} · ${v.root_years} years`],
            v.mode === 'intermediate' && ['Signed by', signers.find((c) => c.id === v.parent_id)?.name],
            hasIca && ['Intermediate CA', `${icaName} · ${keys.find((k) => k.value === v.ica_key)?.label} · ${v.ica_years} years`],
            hasIca && v.limit && ['Only for', lines(v.domains).join(', ')],
          ]} />
          <Info>The private keys are stored encrypted in this console. Nothing trusts a new CA until you publish it to your domain or install it on a computer.</Info>
          <ErrorBar error={error} />
        </>
      )}
    </SimpleDialog>
  );
}

// ================================================================== import a CA and/or intermediate CA
interface ImportFiles {
  cert: string; key: string; key_password: string; chain: string; ca: string; pfx: string; pfx_password: string;
}

interface ImportCheck {
  certs: CertInfo[];
  with_key?: string;
  warnings: string[];
}

const IMP_EMPTY: ImportFiles = { cert: '', key: '', key_password: '', chain: '', ca: '', pfx: '', pfx_password: '' };

export function CaImport({ onClose, onDone }: { onClose: () => void; onDone: (r: { warnings?: string[] }) => void }) {
  const [f, setF] = useState(IMP_EMPTY);
  const [fmt, setFmt] = useState('pem');
  const [check, setCheck] = useState<ImportCheck | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const set = (k: keyof ImportFiles) => (x: string) => { setF((p) => ({ ...p, [k]: x })); setCheck(null); };
  const run = async (dry: boolean) => {
    setBusy(true); setError(null);
    try {
      const body = fmt === 'pfx' ? { ...f, cert: '', key: '' } : { ...f, pfx: '' };
      const r = await api.post<ImportCheck>('/api/pki/cas/import', { ...body, dry_run: dry });
      if (dry) setCheck(r); else onDone(r);
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  const ready = fmt === 'pfx' ? f.pfx : (f.cert || f.ca);
  return (
    <SimpleDialog open wide title="Import a CA" onClose={onClose}
      actions={<>
        <Button icon={<CheckmarkRegular />} disabled={!ready || busy} onClick={() => run(true)}>Check</Button>
        <Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <ArrowUploadRegular />} disabled={!ready || busy} onClick={() => run(false)}>Import</Button>
      </>}>
      <Text>Add your root CA and intermediate CA certificates. With the intermediate's private key, the console can also issue certificates from it; without a key, it can only trust them (for example for LDAPS).</Text>
      <RadioGroup layout="horizontal" value={fmt} onChange={(_, d) => { setFmt(d.value); setCheck(null); }}>
        <Radio value="pem" label="Certificate files (PEM, CRT, CER)" />
        <Radio value="pfx" label="One PFX / P12 file" />
      </RadioGroup>
      {fmt === 'pfx' ? (
        <>
          <PemInput label="CA bundle (.pfx / .p12)" required value={f.pfx} onChange={set('pfx')} accept=".pfx,.p12" />
          <TextField label="Its password" type="password" value={f.pfx_password} onChange={set('pfx_password')} autoComplete="new-password" />
        </>
      ) : (
        <>
          <PemInput label="Intermediate (issuing) CA certificate" value={f.cert} onChange={set('cert')} />
          <PemInput label="Intermediate CA private key (optional)" secret value={f.key} onChange={set('key')} hint="Only needed to issue certificates. Stored encrypted" />
          {f.key && <TextField label="Private key password (if encrypted)" type="password" value={f.key_password} onChange={set('key_password')} autoComplete="new-password" />}
        </>
      )}
      <PemInput label="Root CA certificate" value={f.ca} onChange={set('ca')} />
      <ErrorBar error={error} />
      {check && (
        <Info intent={check.warnings.length ? 'warning' : 'success'} title="These can be imported">
          <div style={{ ...col, gap: 4, marginTop: 4 }}>
            {check.certs.map((c) => <div key={c.sha256}>{c.self_signed ? 'Root' : 'Intermediate'}: <b>{c.common_name || c.subject}</b> · {c.key} · until {fmtDate(c.not_after, false)}{check.with_key === c.common_name ? ' · with private key' : ''}</div>)}
            {check.warnings.map((w) => <div key={w}>⚠ {w}</div>)}
          </div>
        </Info>
      )}
    </SimpleDialog>
  );
}

// ================================================================== put a CA to use
interface TrustResult {
  dc: string;
  ok: boolean;
  error?: string;
}

function TrustResults({ title, results, onClose }: { title: string; results: TrustResult[]; onClose: () => void }) {
  return (
    <SimpleDialog open title={title} onClose={onClose} actions={<Button onClick={onClose}>Close</Button>}>
      {results.map((r) => <Info key={r.dc} intent={r.ok ? 'success' : 'warning'} title={r.dc}>{r.ok ? 'Its certificate checks out. The console now verifies it on every connection.' : `Not changed: ${r.error}.`}</Info>)}
      {results.some((r) => !r.ok) && <Text>To fix that, give the DC a certificate from this CA on the LDAPS tab.</Text>}
    </SimpleDialog>
  );
}

function PublishDialog({ ca, onClose }: { ca: PkiCa; onClose: () => void }) {
  const [nt, setNt] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { notify } = useUi();
  const run = async () => {
    setBusy(true); setError(null);
    try { await api.post(`/api/pki/cas/${ca.id}/publish-ad`, { nt_auth: nt }); notify.success('Published to the domain', 'Windows computers pick it up with their next Group Policy refresh'); onClose(); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open title={`Trust ${ca.name} in the domain`} onClose={onClose} actions={<><Button appearance="primary" disabled={busy} onClick={run}>{busy ? 'Publishing…' : 'Publish'}</Button><Button onClick={onClose}>Cancel</Button></>}>
      <Text>Writes the CA's certificates (never its key) into Active Directory. Every domain-joined Windows computer then trusts certificates issued by it. You need Enterprise Admin rights.</Text>
      <Checkbox checked={nt} onChange={(_, d) => setNt(!!d.checked)} label="Also accept its user certificates for signing in to the domain (smart cards)" />
      {nt && <Info intent="warning">With this on, anyone who can issue certificates here can sign in as anyone, including Domain Admins. Leave it off unless you use smart cards.</Info>}
      <ErrorBar error={error} />
    </SimpleDialog>
  );
}

type AuthorityDialog =
  | { kind: 'wizard' } | { kind: 'import' } | { kind: 'trust'; results: TrustResult[] }
  | { kind: 'key' | 'publish' | 'detail'; ca: PkiCa };

function Authorities({ o, reload }: { o: PkiOverview; reload: () => void }) {
  const { me } = useAuth();
  const can = (p: string) => (me.permissions || []).includes(p);
  const [dlg, setDlg] = useState<AuthorityDialog | null>(null);
  const [url, setUrl] = useState(o.settings.base_url || '');
  const { notify, confirm } = useUi();
  const act = async <T,>(fn: () => Promise<T>, ok?: string): Promise<T | null> => { try { const r = await fn(); if (ok) notify.success(ok); reload(); return r; } catch (e) { notify.error(e); return null; } };
  const applyToConsole = async (ca: PkiCa) => {
    if (await confirm({ title: 'Use it for this console', message: `The console gives itself a certificate from ${ca.name} and renews it on its own. Browsers that don't trust this CA yet will show a warning.`, confirmLabel: 'Use it' }))
      act(() => api.post(`/api/pki/cas/${ca.id}/use-for-console`, {}), 'The console now uses a certificate from this CA');
  };
  const trust = async (ca: PkiCa, off: boolean) => {
    const r = await act(() => api.post<{ results: TrustResult[] }>(`/api/pki/cas/${ca.id}/trust-ldaps`, { off }));
    if (r) { if (off) notify.success('The console no longer verifies DC certificates'); else setDlg({ kind: 'trust', results: r.results }); }
  };
  const del = async (ca: PkiCa) => {
    if (await confirm({ title: `Delete ${ca.name}`, danger: true, confirmLabel: 'Delete', message: `Removes the CA${ca.has_key ? ' and its private key' : ''} from the console. This can't be undone: without another copy of the key, it can never issue or revoke certificates again.` }))
      act(() => api.del(`/api/pki/cas/${ca.id}`), 'CA deleted');
  };
  const ordered: (PkiCa & { depth: number })[] = [];
  const add = (parent: number | null, depth: number) => o.cas.filter((c) => (c.parent_id || null) === parent).forEach((c) => { ordered.push({ ...c, depth }); add(c.id, depth + 1); });
  add(null, 0);
  o.cas.forEach((c) => { if (!ordered.some((x) => x.id === c.id)) ordered.push({ ...c, depth: 0 }); });
  return (
    <div style={{ ...col, gap: 16 }}>
      {o.can_manage && (
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Button appearance="primary" icon={<AddRegular />} onClick={() => setDlg({ kind: 'wizard' })}>Create a CA</Button>
          <Button icon={<ArrowUploadRegular />} onClick={() => setDlg({ kind: 'import' })}>Import a CA</Button>
        </div>
      )}
      {o.cas.length === 0 && <Info title="No certificate authority yet">Create one here, or import the one you already have. Then you can issue certificates for servers, domain controllers and people.</Info>}
      {ordered.map((c) => (
        <Card key={c.id} style={{ marginLeft: c.depth * 28 }}>
          <CardHeader image={<CertificateRegular fontSize={24} />} header={<Text weight="semibold">{c.name}</Text>}
            description={`${c.kind === 'root' ? 'Root CA' : 'Intermediate CA'} · ${c.cert.key} · until ${fmtDate(c.cert.not_after, false)} · ${c.issued} certificate${c.issued === 1 ? '' : 's'} issued`}
            action={(
              <Menu>
                <MenuTrigger><Button appearance="subtle" icon={<MoreHorizontalRegular />} aria-label={`Actions for ${c.name}`} /></MenuTrigger>
                <MenuPopover><MenuList>
                  <MenuItem onClick={() => setDlg({ kind: 'detail', ca: c })}>Details</MenuItem>
                  <MenuItem onClick={() => go(`/api/pki/cas/${c.id}/download`)}>Download certificate (.crt)</MenuItem>
                  <MenuItem onClick={() => go(`/api/pki/cas/${c.id}/download?what=chain`)}>Download with its chain</MenuItem>
                  {c.has_key && <MenuItem onClick={() => go(`/api/public/pki/${c.id}.crl`)}>Download revocation list</MenuItem>}
                  {o.can_manage && <MenuDivider />}
                  {o.can_manage && <MenuItem onClick={() => setDlg({ kind: 'publish', ca: c })}>Trust it in the domain…</MenuItem>}
                  {o.can_manage && can('settings.manage') && <MenuItem onClick={() => trust(c, false)}>Verify LDAPS with it</MenuItem>}
                  {o.can_manage && can('settings.manage') && c.ldaps_dcs.length > 0 && <MenuItem onClick={() => trust(c, true)}>Stop verifying LDAPS</MenuItem>}
                  {o.can_manage && can('settings.manage') && c.can_issue && !c.console && <MenuItem onClick={() => applyToConsole(c)}>Use it for this console's HTTPS</MenuItem>}
                  {o.can_manage && <MenuDivider />}
                  {o.can_manage && c.has_key && <MenuItem onClick={() => setDlg({ kind: 'key', ca: c })}>Take the private key offline…</MenuItem>}
                  {o.can_manage && <MenuItem onClick={() => del(c)}>Delete…</MenuItem>}
                </MenuList></MenuPopover>
              </Menu>
            )} />
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            <Badge appearance="tint" color={c.can_issue ? 'success' : 'informative'}>{c.can_issue ? 'Can issue certificates' : c.has_key ? 'Can\'t issue' : 'Key not in the console'}</Badge>
            {c.console && <Badge appearance="tint" color="brand">This console's HTTPS</Badge>}
            {c.ldaps_dcs.length > 0 && <Badge appearance="tint" color="brand">Verifies LDAPS: {c.ldaps_dcs.join(', ')}</Badge>}
            {c.cert.name_constraints && <Badge appearance="outline">Only {c.cert.name_constraints.permitted.join(', ')}</Badge>}
            {c.revoked > 0 && <Badge appearance="outline">{c.revoked} revoked</Badge>}
          </div>
          {c.kind === 'root' && c.has_key && o.cas.some((x) => x.parent_id === c.id && x.can_issue) && (
            <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>You have an intermediate CA, so the root's key isn't needed here day to day. Take it offline from the menu.</Text>
          )}
        </Card>
      ))}
      {o.can_manage && o.cas.length > 0 && (
        <Card>
          <CardHeader header={<Text weight="semibold">Revocation list address (optional)</Text>} description="Put into new certificates, so other programs can check whether a certificate was revoked." />
          <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
            <div style={{ flex: '1 1 320px' }}><TextField label="Web address" value={url} onChange={setUrl} placeholder="http://pki.example.com"
              hint="A web server you run, over plain http:// (Windows ignores https here; the files are signed, so that's safe). Have it fetch this console's /api/public/pki/<number>.crl and .crt for each CA every day, under the same names. A list is valid for 7 days." /></div>
            <Button onClick={() => act(() => api.put('/api/pki/settings', { base_url: url }), 'Saved')}>Save</Button>
          </div>
        </Card>
      )}
      {dlg?.kind === 'wizard' && <CaWizard overview={o} onClose={() => setDlg(null)} onDone={() => { setDlg(null); notify.success('Certificate authority created'); reload(); }} />}
      {dlg?.kind === 'import' && <CaImport onClose={() => setDlg(null)} onDone={(r) => { setDlg(null); notify.success('Imported', (r.warnings || []).join(' ')); reload(); }} />}
      {dlg?.kind === 'key' && <KeyExportDialog ca={dlg.ca} onClose={() => setDlg(null)} onDone={reload} />}
      {dlg?.kind === 'publish' && <PublishDialog ca={dlg.ca} onClose={() => setDlg(null)} />}
      {dlg?.kind === 'trust' && <TrustResults title="Verify LDAPS" results={dlg.results} onClose={() => { setDlg(null); reload(); }} />}
      {dlg?.kind === 'detail' && <SimpleDialog open wide title={dlg.ca.name} onClose={() => setDlg(null)}><CertSummary c={dlg.ca.cert} /></SimpleDialog>}
    </div>
  );
}

// ================================================================== issue / approve form
function IssueForm({ o, v, setV, fixedKey }: {
  o: PkiOverview; v: IssueValues; setV: React.Dispatch<React.SetStateAction<IssueValues>>; fixedKey?: boolean;
}) {
  const set = <K extends keyof IssueValues>(k: K) => (x: IssueValues[K]) => setV((p) => ({ ...p, [k]: x }));
  const dcs = useAsync(() => api.get<DcConfig[]>('/api/settings/dcs'), []);
  const p = o.profiles.find((x) => x.id === v.profile) || o.profiles[0];
  const issuers = o.cas.filter((c) => c.can_issue);
  return (
    <>
      <SelectField label="What is it for?" value={v.profile} onChange={(x) => setV((s) => ({ ...s, profile: x, days: o.profiles.find((y) => y.id === x)?.days ?? s.days }))}
        options={o.profiles.map((x) => ({ value: x.id, label: x.label }))} hint={p.description} />
      <div style={grid}>
        <SelectField label="Issued by" value={String(v.ca_id ?? '')} onChange={(x) => set('ca_id')(Number(x))} options={issuers.map((c) => ({ value: String(c.id), label: c.name }))} />
        {!fixedKey && <SelectField label="Key" value={v.key} onChange={set('key')} options={o.key_types.map((k) => ({ value: k.id, label: k.label }))} />}
        <TextField label="Valid for (days)" type="number" value={v.days} onChange={set('days')} hint={p.kind === 'host' ? 'Browsers accept at most 397' : undefined} />
      </div>
      {v.profile === 'dc' && (
        <SelectField label="Domain controller" value={v.dc || ''} onChange={(x) => { const d = (dcs.data || []).find((y) => String(y.id) === x); if (d) setV((s) => ({ ...s, dc: x, cn: d.host, sans: [d.host, d.domain].filter(Boolean).join('\n') })); }}
          options={(dcs.data || []).map((d) => ({ value: String(d.id), label: `${d.name} (${d.host})` }))} hint="Fills in the names below" />
      )}
      {p.kind === 'host' && (
        <Field label="Host names and IP addresses" required hint="One per line. Every name people or programs use to reach it">
          <Textarea rows={3} value={v.sans} onChange={(e) => set('sans')(e.target.value)} placeholder={'intranet.example.com\n10.0.0.20'} />
        </Field>
      )}
      {p.kind === 'user' && (
        <>
          <ObjectPicker label="Directory user" types="user" value={v.user_dn} onChange={set('user_dn')} hint="Their name, sign-in name and email go into the certificate" />
          {!v.user_dn && <TextField label="Or just a name" value={v.cn} onChange={set('cn')} placeholder="Jane Smith" />}
          {v.user_dn && <Checkbox checked={!!v.smartcard} onChange={(_, d) => set('smartcard')(!!d.checked)} label="Allow smart card sign-in to Windows" />}
          <Field label="Extra email addresses (optional)"><Textarea rows={2} value={v.sans} onChange={(e) => set('sans')(e.target.value)} /></Field>
        </>
      )}
      {p.kind === 'name' && <TextField label="Name" required value={v.cn} onChange={set('cn')} placeholder="Example Inc scripts" />}
    </>
  );
}
const ISSUE_EMPTY = (o: PkiOverview): IssueValues => ({ profile: 'web', ca_id: (o.cas.find((c) => c.can_issue && c.kind === 'intermediate') || o.cas.find((c) => c.can_issue))?.id, key: 'ec256', days: 397, cn: '', sans: '', user_dn: '', smartcard: false });
const kindOf = (o: PkiOverview, profile: string) => o.profiles.find((x) => x.id === profile)?.kind;
const issueBody = (o: PkiOverview, v: IssueValues) => {
  const kind = kindOf(o, v.profile);
  return { ca_id: v.ca_id, profile: v.profile, key: v.key, days: Number(v.days) || 0, sans: lines(v.sans), cn: kind === 'host' ? (v.profile === 'dc' ? v.cn : '') : v.user_dn ? '' : v.cn,
    user_dn: kind === 'user' ? v.user_dn : '', smartcard: kind === 'user' && !!v.user_dn && !!v.smartcard };
};
const issueReady = (o: PkiOverview, v: IssueValues) => { const k = kindOf(o, v.profile); return v.ca_id && (k === 'host' ? lines(v.sans).length > 0 : k === 'user' ? (v.user_dn || v.cn) : v.cn); };

function IssueDialog({ o, onClose, onDone }: { o: PkiOverview; onClose: () => void; onDone: (r: { id: number }) => void }) {
  const [v, setV] = useState(() => ISSUE_EMPTY(o));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const run = async () => {
    setBusy(true); setError(null);
    try { onDone(await api.post<{ id: number }>('/api/pki/issue', issueBody(o, v))); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open wide title="New certificate" onClose={onClose}
      actions={<><Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <CertificateRegular />} disabled={busy || !issueReady(o, v)} onClick={run}>Issue</Button><Button onClick={onClose}>Cancel</Button></>}>
      <IssueForm o={o} v={v} setV={setV} />
      <ErrorBar error={error} />
    </SimpleDialog>
  );
}

// ================================================================== one certificate
function CertDialog({ id, o, onClose, onChanged }: { id: number; o: PkiOverview; onClose: () => void; onChanged: () => void }) {
  const q = useAsync(() => api.get<CertDetail>(`/api/pki/certs/${id}`), [id]);
  const dcs = useAsync(() => api.get<DcConfig[]>('/api/settings/dcs'), []);
  const { me } = useAuth();
  const can = (p: string) => (me.permissions || []).includes(p);
  const [pw, setPw] = useState('');
  const [reason, setReason] = useState('unspecified');
  const [dc, setDc] = useState('');
  const [busy, setBusy] = useState(false);
  const { notify, confirm } = useUi();
  const c = q.data;
  const exp = async (format: string) => { try { const r = await api.post<{ filename: string; data: string }>(`/api/pki/certs/${id}/export`, { format, password: pw }); saveBase64(r.filename, r.data); } catch (e) { notify.error(e); } };
  const changed = () => { q.reload(); onChanged(); };
  const revoke = async () => {
    if (!c) return;
    if (!(await confirm({ title: 'Revoke this certificate', danger: true, confirmLabel: 'Revoke', message: `${c.cn} can't be un-revoked. Programs that check revocation stop accepting it.` }))) return;
    try { const r = await api.post<{ crl?: boolean }>(`/api/pki/certs/${id}/revoke`, { reason }); notify.success('Revoked', r.crl ? 'The revocation list was updated' : 'The CA\'s key is offline, so its revocation list can\'t be updated here'); changed(); } catch (e) { notify.error(e); }
  };
  const forget = async () => {
    if (!(await confirm({ title: 'Remove the private key', danger: true, confirmLabel: 'Remove', message: 'Make sure you exported it first. It can\'t be recovered.' }))) return;
    try { await api.post(`/api/pki/certs/${id}/forget-key`); notify.success('Key removed'); changed(); } catch (e) { notify.error(e); }
  };
  const install = async () => {
    const d = (dcs.data || []).find((x) => String(x.id) === dc);
    if (!d) return;
    if (!(await confirm({ title: `Install on ${d.name}`, confirmLabel: 'Install and restart Samba',
      message: `${d.name} will use this certificate for LDAPS. Samba restarts, so sign-ins through this DC pause for a few seconds. If it doesn't come back with the new certificate, the old one is restored.` }))) return;
    setBusy(true);
    try { const r = await api.post<{ steps: string[] }>(`/api/pki/certs/${id}/install-dc`, { dc_id: Number(dc) }); notify.success(`Installed on ${d.name}`, r.steps.join('. ')); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open wide title={c?.cn || 'Certificate'} onClose={onClose} actions={<Button onClick={onClose}>Close</Button>}>
      <ErrorBar error={q.error} />
      {q.loading && !c && <Loading />}
      {c && (
        <div style={{ ...col, gap: 16 }}>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            <StatusTag s={c.status} />
            <Badge appearance="outline">{o.profiles.find((p) => p.id === c.profile)?.label}</Badge>
            <Badge appearance="outline">from {c.ca}</Badge>
            <Badge appearance="tint" color={c.has_key ? 'success' : 'informative'}>{c.has_key ? 'Private key stored here' : 'Private key not here'}</Badge>
          </div>
          {c.revoked && <Info intent="warning" title="Revoked">{fmtDate(c.revoked.at)} by {c.revoked.by} ({c.revoked.reason.replace(/_/g, ' ')})</Info>}
          <CertSummary c={{ ...c.detail, sans: c.sans }} />
          {o.can_issue && (
            <Card>
              <CardHeader header={<Text weight="semibold">Download</Text>} />
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <Button size="small" onClick={() => exp('pem')}>Certificate (.crt)</Button>
                <Button size="small" onClick={() => exp('der')}>For Windows (.cer)</Button>
                <Button size="small" onClick={() => exp('chain')}>Full chain</Button>
              </div>
              {c.has_key && (
                <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
                  <TextField label="Password for the private key" type="password" value={pw} onChange={setPw} autoComplete="new-password" hint="At least 8 characters" />
                  <Button size="small" appearance="primary" disabled={pw.length < 8} onClick={() => exp('pfx')}>With key (.pfx)</Button>
                  <Button size="small" disabled={pw.length < 8} onClick={() => exp('key')}>Key only (.key)</Button>
                  <Button size="small" appearance="subtle" onClick={forget}>Remove the key from the console</Button>
                </div>
              )}
            </Card>
          )}
          {c.profile === 'dc' && c.has_key && can('dcs.manage') && c.status !== 'revoked' && (
            <Card>
              <CardHeader header={<Text weight="semibold">Install on a Samba domain controller</Text>} description="Over SSH. Replaces its LDAPS certificate and restarts Samba." />
              <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
                <div style={{ minWidth: 260 }}><SelectField label="Domain controller" value={dc} onChange={setDc} options={(dcs.data || []).filter((d) => d.type !== 'windows' && d.ssh?.enabled).map((d) => ({ value: String(d.id), label: `${d.name} (${d.host})` }))} /></div>
                <Button icon={busy ? <Spinner size="extra-tiny" /> : <ShieldKeyholeRegular />} disabled={!dc || busy} onClick={install}>{busy ? 'Installing…' : 'Install'}</Button>
              </div>
            </Card>
          )}
          {c.owner && o.can_issue && !c.revoked && <div><Button size="small" onClick={async () => { try { await api.post(`/api/pki/certs/${id}/publish-user`); notify.success(`Added to ${dnName(c.owner)}'s account`); } catch (e) { notify.error(e); } }}>Add to the user's account in AD (for encrypted email)</Button></div>}
          {o.can_issue && !c.revoked && (
            <Card>
              <CardHeader header={<Text weight="semibold">Revoke</Text>} />
              <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
                <div style={{ minWidth: 260 }}><SelectField label="Why" value={reason} onChange={setReason} options={[['unspecified', 'No reason given'], ['key_compromise', 'The key may have been stolen'], ['superseded', 'Replaced by a new one'], ['affiliation_changed', 'The person or owner changed'], ['cessation_of_operation', 'No longer used']].map(([value, label]) => ({ value, label }))} /></div>
                <Button onClick={revoke}>Revoke</Button>
              </div>
            </Card>
          )}
          <details><summary style={{ cursor: 'pointer' }}>Show as text</summary><Mono>{c.pem}</Mono></details>
        </div>
      )}
    </SimpleDialog>
  );
}

function CertList({ o, reload }: { o: PkiOverview; reload: () => void }) {
  const q = useAsync(() => api.get<CertRow[]>('/api/pki/certs'), []);
  const [dlg, setDlg] = useState<{ kind: 'new' } | { kind: 'cert'; id: number } | null>(null);
  const [filter, setFilter] = useState('');
  const { notify } = useUi();
  const rows = (q.data || []).filter((c) => !filter || `${c.cn} ${c.sans.join(' ')} ${c.serial} ${c.by}`.toLowerCase().includes(filter.toLowerCase()));
  const issuers = o.cas.some((c) => c.can_issue);
  return (
    <div style={col}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        {o.can_issue && <Button appearance="primary" icon={<AddRegular />} disabled={!issuers} onClick={() => setDlg({ kind: 'new' })}>New certificate</Button>}
        <div style={{ flex: 1 }} />
        <TextField value={filter} onChange={setFilter} placeholder="Find a certificate" />
      </div>
      {o.can_issue && !issuers && <Info title="You need a CA that can issue">Create or import one on the Authorities tab.</Info>}
      <ErrorBar error={q.error} />
      <DataTable rows={rows} loading={q.loading && !q.data} getKey={(r) => r.id} onOpen={(r) => setDlg({ kind: 'cert', id: r.id })} empty="No certificates yet"
        columns={[
          { key: 'cn', label: 'Name', primary: true },
          { key: 'profile', label: 'For', render: (r) => o.profiles.find((p) => p.id === r.profile)?.label || r.profile },
          { key: 'status', label: 'Status', render: (r) => <StatusTag s={r.status} /> },
          { key: 'not_after', label: 'Expires', render: (r) => fmtDate(r.not_after, false) },
          { key: 'ca', label: 'Issued by' },
          { key: 'by', label: 'Requested / issued', render: (r) => r.by },
        ]} />
      {dlg?.kind === 'new' && <IssueDialog o={o} onClose={() => setDlg(null)} onDone={(r) => { notify.success('Certificate issued'); q.reload(); reload(); setDlg({ kind: 'cert', id: r.id }); }} />}
      {dlg?.kind === 'cert' && <CertDialog id={dlg.id} o={o} onClose={() => setDlg(null)} onChanged={() => { q.reload(); reload(); }} />}
    </div>
  );
}

// ================================================================== requests
interface RequestForm {
  how: string; csr: string; profile: string; cn: string; sans: string; user_dn: string; note: string;
}

function RequestDialog({ o, onClose, onDone }: { o: PkiOverview; onClose: () => void; onDone: (r: unknown) => void }) {
  const [v, setV] = useState<RequestForm>({ how: 'csr', csr: '', profile: 'web', cn: '', sans: '', user_dn: '', note: '' });
  const [read, setRead] = useState<{ cn?: string; subject: string; sans: string[]; key: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const set = (k: keyof RequestForm) => (x: string) => { setV((p) => ({ ...p, [k]: x })); if (k === 'csr') setRead(null); };
  const body = { csr: v.how === 'csr' ? v.csr : '', profile: v.profile, note: v.note, ...(v.how === 'csr' ? {} : { cn: v.cn, sans: lines(v.sans), user_dn: v.user_dn }) };
  const run = async (dry: boolean) => {
    setBusy(true); setError(null);
    try { const r = await api.post('/api/pki/requests', { ...body, dry_run: dry }); if (dry) setRead(r); else onDone(r); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  const kind = kindOf(o, v.profile);
  return (
    <SimpleDialog open wide title="Request a certificate" onClose={onClose}
      actions={<>{v.how === 'csr' && <Button disabled={busy || !v.csr} onClick={() => run(true)}>Read it</Button>}
        <Button appearance="primary" disabled={busy || (v.how === 'csr' ? !v.csr : !(v.cn || v.user_dn || v.sans))} onClick={() => run(false)}>Send request</Button></>}>
      <RadioGroup layout="horizontal" value={v.how} onChange={(_, d) => set('how')(d.value)}>
        <Radio value="csr" label="I have a certificate request (CSR)" />
        <Radio value="form" label="I don't have one" />
      </RadioGroup>
      <SelectField label="What is it for?" value={v.profile} onChange={set('profile')} options={o.profiles.map((p) => ({ value: p.id, label: p.label }))} />
      {v.how === 'csr' ? <PemInput label="Certificate request" required value={v.csr} onChange={set('csr')} accept=".csr,.req,.pem,.txt" hint="Starts with -----BEGIN CERTIFICATE REQUEST-----. The private key stays on your server." /> : (
        <>
          {kind === 'user' && <ObjectPicker label="Directory user" types="user" value={v.user_dn} onChange={set('user_dn')} />}
          {kind === 'host' && <Field label="Host names and IP addresses, one per line"><Textarea rows={3} value={v.sans} onChange={(e) => set('sans')(e.target.value)} /></Field>}
          {kind === 'name' && <TextField label="Name" value={v.cn} onChange={set('cn')} />}
        </>
      )}
      {read && <Info intent="success" title={read.cn || read.subject}>{read.sans.length ? `Names: ${read.sans.join(', ')}` : 'No names in it; the approver can add them'} · {read.key}</Info>}
      <Field label="Note for the approver (optional)"><Textarea rows={2} value={v.note} onChange={(e) => set('note')(e.target.value)} /></Field>
      <ErrorBar error={error} />
    </SimpleDialog>
  );
}

function DecideDialog({ r, o, onClose, onDone }: { r: CertRequest; o: PkiOverview; onClose: () => void; onDone: (approved: boolean) => void }) {
  const [v, setV] = useState<IssueValues>(() => ({ ...ISSUE_EMPTY(o), profile: r.profile, days: o.profiles.find((p) => p.id === r.profile)?.days ?? 397, sans: r.sans.join('\n'), cn: r.cn, user_dn: r.user_dn }));
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { confirm } = useUi();
  const run = async (yes: boolean) => {
    if (!yes && !(await confirm({ title: 'Deny this request', message: `${r.by} will see that it was denied${reason ? `: “${reason}”` : ''}.`, confirmLabel: 'Deny' }))) return;
    setBusy(true); setError(null);
    try {
      if (yes) { const b = issueBody(o, v); await api.post(`/api/pki/requests/${r.id}/approve`, { ...b, cn: v.cn }); } else await api.post(`/api/pki/requests/${r.id}/deny`, { reason });
      onDone(yes);
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open wide title={`Request from ${r.by}`} onClose={onClose}
      actions={<><Button appearance="primary" icon={<CheckmarkRegular />} disabled={busy || !v.ca_id} onClick={() => run(true)}>Approve and issue</Button><Button icon={<DismissRegular />} disabled={busy} onClick={() => run(false)}>Deny</Button></>}>
      <Info title="Check before approving">The names below are what the certificate will vouch for. Make sure {r.by} really controls them; change them if not.</Info>
      <KeyValues items={[['Asked', fmtDate(r.created)], ['Asks for', r.cn || dnName(r.user_dn) || r.sans.join(', ')], r.csr ? ['Key in the request', r.key] : null, r.note ? ['Note', r.note] : null]} />
      <IssueForm o={o} v={v} setV={setV} fixedKey={!!r.csr} />
      <TextField label="Reason, if you deny it (optional)" value={reason} onChange={setReason} />
      <ErrorBar error={error} />
    </SimpleDialog>
  );
}

const REQUEST_STATUS: Record<CertRequest['status'], [BadgeColor, string]> = { pending: ['warning', 'Waiting'], approved: ['success', 'Approved'], denied: ['danger', 'Denied'] };

function Requests({ o, reload }: { o: PkiOverview; reload: () => void }) {
  const q = useAsync(() => api.get<CertRequest[]>('/api/pki/requests'), []);
  const { me } = useAuth();
  const [dlg, setDlg] = useState<{ kind: 'new' } | { kind: 'decide'; r: CertRequest } | { kind: 'cert'; id: number } | null>(null);
  const { notify } = useUi();
  const done = (msg: string) => { notify.success(msg); setDlg(null); q.reload(); reload(); };
  return (
    <div style={col}>
      {(me.permissions || []).includes('certs.request') && <div><Button appearance="primary" icon={<DocumentAddRegular />} onClick={() => setDlg({ kind: 'new' })}>Request a certificate</Button></div>}
      {!o.can_issue && <Info>You see your own requests. Someone who may issue certificates has to approve them.</Info>}
      <ErrorBar error={q.error} />
      <DataTable rows={q.data} loading={q.loading && !q.data} getKey={(r) => r.id} empty="No requests"
        columns={[
          { key: 'cn', label: 'For', render: (r) => r.cn || dnName(r.user_dn) || r.sans.join(', ') },
          { key: 'profile', label: 'Kind', render: (r) => o.profiles.find((p) => p.id === r.profile)?.label },
          { key: 'by', label: 'From' },
          { key: 'created', label: 'Asked', render: (r) => fmtDate(r.created) },
          { key: 'status', label: 'Status', render: (r) => <span><Badge appearance="tint" color={REQUEST_STATUS[r.status][0]}>{REQUEST_STATUS[r.status][1]}</Badge>{r.reason ? ` ${r.reason}` : ''}</span> },
          { key: 'x', label: '', render: (r) => (r.status === 'pending' && o.can_issue ? <Button size="small" appearance="primary" onClick={() => setDlg({ kind: 'decide', r })}>Review</Button>
            : r.cert_id ? <Button size="small" onClick={() => setDlg({ kind: 'cert', id: r.cert_id! })}>Open certificate</Button> : null) },
        ]} />
      {dlg?.kind === 'new' && <RequestDialog o={o} onClose={() => setDlg(null)} onDone={() => done('Request sent')} />}
      {dlg?.kind === 'decide' && <DecideDialog r={dlg.r} o={o} onClose={() => setDlg(null)} onDone={(yes) => done(yes ? 'Approved and issued' : 'Denied')} />}
      {dlg?.kind === 'cert' && <CertDialog id={dlg.id} o={o} onClose={() => setDlg(null)} onChanged={reload} />}
    </div>
  );
}

// ================================================================== page
export default function Certificates() {
  const nav = useNavigate();
  const tab = useLocation().pathname.split('/')[2] || 'issued';
  const q = useAsync(() => api.get<PkiOverview>('/api/pki/overview'), []);
  const o = q.data;
  const [publish, setPublish] = useState<PkiCa | null>(null);
  useEffect(() => { q.reload(); }, [tab]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <Page title="Certificates" description="Your own certificate authority: issue certificates for servers, domain controllers and people, approve requests, and revoke them."
      commands={[{ label: 'Refresh', icon: <ArrowSyncRegular />, onClick: q.reload }]}>
      <TabList selectedValue={tab} onTabSelect={(_, d) => nav(d.value === 'issued' ? '/certificates' : `/certificates/${d.value}`)}>
        <Tab value="issued">Certificates</Tab>
        <Tab value="requests">Requests{o?.pending ? ` (${o.pending})` : ''}</Tab>
        <Tab value="ldaps">LDAPS</Tab>
        <Tab value="authorities">Authorities</Tab>
      </TabList>
      <ErrorBar error={q.error} />
      {!o && q.loading && <Loading />}
      {o && o.expiring > 0 && tab === 'issued' && <Info intent="warning" title={`${o.expiring} certificate${o.expiring === 1 ? '' : 's'} expire${o.expiring === 1 ? 's' : ''} within 30 days`}>Issue new ones and install them in time.</Info>}
      {o && tab === 'issued' && <CertList o={o} reload={q.reload} />}
      {o && tab === 'requests' && <Requests o={o} reload={q.reload} />}
      {o && tab === 'ldaps' && <Ldaps o={o} reload={q.reload} onPublish={setPublish} />}
      {publish && <PublishDialog ca={publish} onClose={() => setPublish(null)} />}
      {o && tab === 'authorities' && <Authorities o={o} reload={q.reload} />}
    </Page>
  );
}
