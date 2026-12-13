import React, { useMemo, useRef, useState } from 'react';
import { Badge, Button, Checkbox, Spinner, Tab, TabList, Text, Tooltip, tokens } from '@fluentui/react-components';
import {
  AddRegular, ArrowSyncRegular, ArrowDownloadRegular, ArrowUploadRegular, DeleteRegular, BranchCompareRegular, HistoryRegular, CopyRegular,
} from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Loading, Mono, Page, SelectField, SimpleDialog, TextField, OuPicker, useAsync, useUi } from '../components/common.tsx';
import { fmtDate, copyText } from '../util.ts';

const CAT_LABEL: Record<string, string> = { ous: 'OUs', users: 'Users', groups: 'Groups', computers: 'Computers', contacts: 'Contacts', gpos: 'Group Policy', dns: 'DNS', policies: 'Password policies', sites: 'Sites' };
const CHANGE: Record<string, { label: string; color: 'informative' | 'danger' | 'warning' }> = { added: { label: 'Added since', color: 'informative' }, deleted: { label: 'Deleted', color: 'danger' }, modified: { label: 'Changed', color: 'warning' }, replaced: { label: 'Replaced', color: 'warning' } };
const fmtSize = (n: number) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
const show = (v: unknown) => (v === null || v === undefined ? '(not set)' : (Array.isArray(v) ? v : [v]).map((x: any) => (typeof x === 'object' ? (x.$binary ? `binary (${Math.round(x.$binary.length * 0.75)} bytes)` : JSON.stringify(x)) : String(x))).join('\n'));

interface Snapshot {
  id: string;
  created: string;
  note?: string;
  imported?: boolean;
  created_by: string;
  domain: string;
  counts: Record<string, number>;
  size: number;
}

/** One difference between a snapshot and AD now (or another snapshot). */
interface Change {
  id: string;
  category: string;
  change: string;
  name: string;
  dn?: string;
  old_dn?: string;
  moved?: boolean;
  detail: string;
  attrs?: { name: string; old: unknown; new: unknown }[];
  members?: { added: string[]; removed: string[] };
  files?: { missing: string[]; extra: string[]; changed: string[] };
  records?: { missing: string[]; extra: string[] };
  acl?: boolean;
  acl_detail?: { old: number; new: number };
}

interface Diff {
  total: number;
  summary: Record<string, Record<string, number>>;
  changes: Change[];
  same_domain: boolean;
  snapshot: { domain: string };
}

interface RestoreStep {
  id: string;
  category: string;
  label: string;
  action: string;
  default?: boolean;
  detail?: string;
  warnings: string[];
}

interface RestoreResult {
  ok: boolean;
  results: { id: string; label: string; ok: boolean; detail: string }[];
  passwords: { dn: string; password: string }[];
}

function CreateDialog({ categories, onClose, onDone }: { categories: string[]; onClose: () => void; onDone: () => void }) {
  const [note, setNote] = useState('');
  const [cats, setCats] = useState(categories);
  const [scope, setScope] = useState('');
  const [busy, setBusy] = useState(false);
  const { notify } = useUi();
  const go = async () => {
    setBusy(true);
    try { const m = await api.post<{ counts: Record<string, number> }>('/api/snapshots', { note, categories: cats, scope }); notify.success('Snapshot taken', `${Object.entries(m.counts).filter(([, v]) => v).map(([k, v]) => `${v} ${k}`).join(', ')}`); onDone(); onClose(); } catch (e) { notify.error(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open title="Take a snapshot" onClose={onClose}
      actions={<><Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <HistoryRegular />} disabled={busy || !cats.length} onClick={go}>{busy ? 'Taking snapshot…' : 'Take snapshot'}</Button><Button onClick={onClose}>Cancel</Button></>}>
      <TextField label="Note" value={note} onChange={setNote} placeholder="e.g. Before restructuring Sales OUs" />
      <Text weight="semibold">Include</Text>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 2 }}>
        {categories.map((c) => <Checkbox key={c} label={CAT_LABEL[c] || c} checked={cats.includes(c)} onChange={(_, d) => setCats(!!d.checked ? [...cats, c] : cats.filter((x) => x !== c))} />)}
      </div>
      <OuPicker label="Only this OU and below (optional, for directory objects)" value={scope} onChange={setScope} hint="Leave empty for the whole domain." />
      <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Passwords, LAPS passwords and BitLocker keys are never included. The file is encrypted at rest in the console's data volume.</Text>
    </SimpleDialog>
  );
}

function ChangeDetail({ c, onClose }: { c: Change; onClose: () => void }) {
  return (
    <SimpleDialog open wide title={`${c.name} · ${CHANGE[c.change]?.label}`} onClose={onClose}>
      {c.dn && <Text size={200}><code>{c.dn}</code></Text>}
      <Text>{c.detail}</Text>
      {c.moved && <Info>Moved or renamed: it was at <code>{c.old_dn}</code></Info>}
      {!!c.attrs?.length && (
        <DataTable compact rows={c.attrs} getKey={(r) => r.name}
          columns={[
            { key: 'name', label: 'Attribute' },
            { key: 'old', label: 'In the snapshot', render: (r) => <pre style={{ margin: 0, whiteSpace: 'pre-wrap', fontSize: 12 }}>{show(r.old)}</pre> },
            { key: 'new', label: 'Now', render: (r) => <pre style={{ margin: 0, whiteSpace: 'pre-wrap', fontSize: 12 }}>{show(r.new)}</pre> },
          ]} />
      )}
      {c.members && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
          <div><Text weight="semibold">Removed since (restore re-adds)</Text><Mono maxHeight={180}>{c.members.removed.join('\n') || '—'}</Mono></div>
          <div><Text weight="semibold">Added since (restore removes)</Text><Mono maxHeight={180}>{c.members.added.join('\n') || '—'}</Mono></div>
        </div>
      )}
      {c.files && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 12 }}>
          <div><Text weight="semibold">Files missing now</Text><Mono maxHeight={160}>{c.files.missing.join('\n') || '—'}</Mono></div>
          <div><Text weight="semibold">Files added since</Text><Mono maxHeight={160}>{c.files.extra.join('\n') || '—'}</Mono></div>
          <div><Text weight="semibold">Files changed</Text><Mono maxHeight={160}>{c.files.changed.join('\n') || '—'}</Mono></div>
        </div>
      )}
      {c.records && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
          <div><Text weight="semibold">Records missing now</Text><Mono maxHeight={160}>{c.records.missing.join('\n') || '—'}</Mono></div>
          <div><Text weight="semibold">Records added since</Text><Mono maxHeight={160}>{c.records.extra.join('\n') || '—'}</Mono></div>
        </div>
      )}
      {c.acl && <Info>Explicit permissions differ ({c.acl_detail?.old} in the snapshot, {c.acl_detail?.new} now).</Info>}
    </SimpleDialog>
  );
}

function Compare({ snap, all, onClose, onRestore }: { snap: Snapshot; all: Snapshot[]; onClose: () => void; onRestore: () => void }) {
  const [against, setAgainst] = useState('live');
  const { data, loading, error } = useAsync(() => api.get<Diff>(`/api/snapshots/${snap.id}/diff`, { against }), [snap.id, against]);
  const [cat, setCat] = useState('all');
  const [open, setOpen] = useState<Change | null>(null);
  const rows = (data?.changes || []).filter((c) => cat === 'all' || c.category === cat);
  return (
    <SimpleDialog open wide title={`Compare snapshot ${fmtDate(snap.created)}`} onClose={onClose}
      actions={<><Button appearance="primary" icon={<HistoryRegular />} disabled={!data || against !== 'live' || !data.total} onClick={onRestore}>Restore from this snapshot…</Button><Button onClick={onClose}>Close</Button></>}>
      <SelectField label="Compare with" value={against} onChange={setAgainst}
        options={[{ value: 'live', label: 'Active Directory now' }, ...all.filter((m) => m.id !== snap.id).map((m) => ({ value: m.id, label: `Snapshot ${fmtDate(m.created)}${m.note ? ` · ${m.note}` : ''}` }))]} />
      <ErrorBar error={error} />
      {loading && <Loading label="Reading the current state and comparing…" />}
      {data && (
        <>
          <Info intent={data.total ? 'warning' : 'success'} title={data.total ? `${data.total} difference(s)` : 'No differences'}>
            {Object.entries(data.summary).map(([k, s]) => (
              <span key={k} style={{ marginRight: 14, display: 'inline-block' }}><b>{CAT_LABEL[k] || k}</b>: {s.deleted ? `${s.deleted} deleted ` : ''}{s.replaced ? `${s.replaced} replaced ` : ''}{s.modified ? `${s.modified} changed ` : ''}{s.added ? `${s.added} added` : ''}</span>
            ))}
            {!data.same_domain && <div>The snapshot is from another domain ({data.snapshot.domain}); objects are matched by location.</div>}
          </Info>
          {data.total > 0 && (
            <>
              <TabList size="small" selectedValue={cat} onTabSelect={(_, d) => setCat(String(d.value))}>
                <Tab value="all">All ({data.total})</Tab>
                {Object.keys(data.summary).map((k) => <Tab key={k} value={k}>{CAT_LABEL[k] || k}</Tab>)}
              </TabList>
              <DataTable compact rows={rows} getKey={(r) => r.id} onOpen={setOpen}
                columns={[
                  { key: 'change', label: '', render: (r) => <Badge appearance="tint" color={CHANGE[r.change].color}>{CHANGE[r.change].label}</Badge> },
                  { key: 'category', label: 'Type', render: (r) => CAT_LABEL[r.category] || r.category },
                  { key: 'name', label: 'Name', primary: true },
                  { key: 'detail', label: 'What changed' },
                ]} />
            </>
          )}
        </>
      )}
      {open && <ChangeDetail c={open} onClose={() => setOpen(null)} />}
    </SimpleDialog>
  );
}

function RestoreWizard({ snap, onClose }: { snap: Snapshot; onClose: () => void }) {
  const { data, loading, error } = useAsync(() => api.post<{ steps: RestoreStep[]; warnings: string[] }>(`/api/snapshots/${snap.id}/restore`, { apply: false }), [snap.id]);
  const [sel, setSel] = useState<Set<string> | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<RestoreResult | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const { confirm, notify } = useUi();
  const steps = data?.steps || [];
  const selected = sel || new Set(steps.filter((s) => s.default).map((s) => s.id));
  const toggle = (id: string, on: boolean) => { const n = new Set(selected); if (on) n.add(id); else n.delete(id); setSel(n); };
  const groups = useMemo(() => {
    const g: Record<string, RestoreStep[]> = {};
    steps.forEach((s) => { (g[s.category] = g[s.category] || []).push(s); });
    return g;
  }, [steps]);
  const apply = async () => {
    const n = selected.size;
    if (!(await confirm({ title: 'Restore from snapshot', message: `Apply ${n} change(s) to Active Directory now? Everything is written as you and recorded in the audit log.`, danger: [...selected].some((id) => steps.find((s) => s.id === id)?.action.startsWith('delete')) }))) return;
    setBusy(true); setErr(null);
    try { setResult(await api.post<RestoreResult>(`/api/snapshots/${snap.id}/restore`, { apply: true, selected: [...selected] })); } catch (e) { setErr(e); } finally { setBusy(false); }
  };
  if (result) {
    return (
      <SimpleDialog open wide title={result.ok ? 'Restore finished' : 'Restore finished with problems'} onClose={onClose}>
        <DataTable compact rows={result.results} getKey={(r) => r.id}
          columns={[
            { key: 'label', label: 'Step' },
            { key: 'ok', label: 'Result', render: (r) => <Badge appearance="tint" color={r.ok ? 'success' : 'danger'}>{r.ok ? 'Done' : 'Failed'}</Badge> },
            { key: 'detail', label: 'Detail', render: (r) => <span style={{ color: r.ok ? undefined : tokens.colorPaletteRedForeground1 }}>{r.detail}</span> },
          ]} />
        {result.passwords.length > 0 && (
          <Info intent="warning" title="New passwords for restored user accounts (shown only once)">
            {result.passwords.map((p) => (
              <div key={p.dn} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                <code>{p.dn.split(',')[0].replace(/^CN=/, '')}</code><code>{p.password}</code>
                <Button size="small" appearance="subtle" icon={<CopyRegular />} onClick={() => { copyText(p.password); notify.success('Copied'); }} />
              </div>
            ))}
            <div>They must be changed at first sign-in.</div>
          </Info>
        )}
      </SimpleDialog>
    );
  }
  return (
    <SimpleDialog open wide title={`Restore from snapshot ${fmtDate(snap.created)}`} onClose={onClose}
      actions={<><Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <HistoryRegular />} disabled={busy || !selected.size} onClick={apply}>{busy ? 'Restoring…' : `Restore ${selected.size} change(s)`}</Button><Button onClick={onClose}>Cancel</Button></>}>
      <ErrorBar error={error || err} />
      {loading && <Loading label="Comparing the snapshot with Active Directory now…" />}
      {data && (
        <>
          {data.warnings.map((w) => <Info key={w} intent="warning">{w}</Info>)}
          {!steps.length && <Info intent="success">Active Directory already matches this snapshot.</Info>}
          {steps.length > 0 && <Text>Review what will be put back. Items added after the snapshot are listed but not selected; tick them to delete them too.</Text>}
          {Object.entries(groups).map(([cat, list]) => (
            <div key={cat}>
              <Text weight="semibold">{CAT_LABEL[cat] || cat}</Text>
              {list.map((s) => (
                <div key={s.id} style={{ display: 'grid', gridTemplateColumns: '32px 1fr', alignItems: 'start' }}>
                  <Checkbox checked={selected.has(s.id)} onChange={(_, d) => toggle(s.id, !!d.checked)} />
                  <div style={{ paddingTop: 6 }}>
                    <Text>{s.label}</Text>{s.action.startsWith('delete') && <Badge size="small" color="danger" style={{ marginLeft: 6 }}>deletes</Badge>}
                    {s.detail && <Text block size={200} style={{ color: tokens.colorNeutralForeground3 }}>{s.detail}</Text>}
                    {s.warnings.map((w) => <Text key={w} block size={200} style={{ color: tokens.colorPaletteMarigoldForeground1 }}>⚠ {w}</Text>)}
                  </div>
                </div>
              ))}
            </div>
          ))}
        </>
      )}
    </SimpleDialog>
  );
}

export default function Snapshots() {
  const { data, loading, error, reload } = useAsync(() => api.get<{ snapshots: Snapshot[]; categories: string[] }>('/api/snapshots'), []);
  const [create, setCreate] = useState(false);
  const [compare, setCompare] = useState<Snapshot | null>(null);
  const [restore, setRestore] = useState<Snapshot | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const { notify, confirm } = useUi();
  const upload = async (file: File) => {
    const buf = new Uint8Array(await file.arrayBuffer());
    let bin = '';
    for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
    try { await api.post('/api/snapshots/upload', { data: btoa(bin) }); notify.success('Snapshot imported'); reload(); } catch (e) { notify.error(e); }
  };
  const del = async (m: Snapshot) => {
    if (!(await confirm({ title: 'Delete snapshot', message: `Delete the snapshot from ${fmtDate(m.created)}? This can't be undone.`, danger: true }))) return;
    try { await api.del(`/api/snapshots/${m.id}`); reload(); } catch (e) { notify.error(e); }
  };
  const list = data?.snapshots || [];
  return (
    <Page title="Configuration snapshots" description="Point-in-time copies of the directory, Group Policy, DNS and policies. Compare any snapshot with AD now, and put back what changed."
      commands={[
        { label: 'Take snapshot', icon: <AddRegular />, primary: true, onClick: () => setCreate(true) },
        { label: 'Upload', icon: <ArrowUploadRegular />, onClick: () => fileRef.current?.click() },
        { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload },
      ]}>
      <input ref={fileRef} type="file" accept=".gz,.json" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) upload(f); e.target.value = ''; }} />
      <ErrorBar error={error} />
      <DataTable rows={list} loading={loading} getKey={(r) => r.id} onOpen={setCompare} empty="No snapshots yet. Take one before making big changes."
        columns={[
          { key: 'created', label: 'Taken', primary: true, render: (r) => fmtDate(r.created) },
          { key: 'note', label: 'Note', render: (r) => <span>{r.note || '—'}{r.imported && <Badge size="small" appearance="outline" style={{ marginLeft: 6 }}>uploaded</Badge>}</span> },
          { key: 'created_by', label: 'By' },
          { key: 'domain', label: 'Domain' },
          { key: 'counts', label: 'Contents', render: (r) => <Tooltip relationship="label" content={Object.entries(r.counts).map(([k, v]) => `${k}: ${v}`).join(' · ')}><span>{(r.counts.users || 0) + (r.counts.groups || 0) + (r.counts.computers || 0) + (r.counts.ous || 0) + (r.counts.contacts || 0)} objects, {r.counts.gpos || 0} GPOs, {r.counts.dns_records || 0} DNS records</span></Tooltip> },
          { key: 'size', label: 'Size', render: (r) => fmtSize(r.size) },
          { key: 'x', label: '', render: (r) => (
            <span style={{ display: 'inline-flex', gap: 2 }}>
              <Button size="small" icon={<BranchCompareRegular />} onClick={() => setCompare(r)}>Compare</Button>
              <Tooltip content="Restore from this snapshot…" relationship="label"><Button size="small" appearance="subtle" icon={<HistoryRegular />} onClick={() => setRestore(r)} /></Tooltip>
              <Tooltip content="Download (decrypted .json.gz)" relationship="label"><Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={() => { window.location.href = `/api/snapshots/${r.id}/download`; }} /></Tooltip>
              <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => del(r)} />
            </span>
          ) },
        ]} />
      {create && data && <CreateDialog categories={data.categories} onClose={() => setCreate(false)} onDone={reload} />}
      {compare && <Compare snap={compare} all={list} onClose={() => setCompare(null)} onRestore={() => { setRestore(compare); setCompare(null); }} />}
      {restore && <RestoreWizard snap={restore} onClose={() => { setRestore(null); reload(); }} />}
    </Page>
  );
}
