import React, { useState } from 'react';
import { Badge, Button, Card, CardHeader, Spinner, Switch, Text, Tooltip, tokens } from '@fluentui/react-components';
import { ArrowSyncRegular, ArrowSwapRegular, ShieldKeyholeRegular } from '@fluentui/react-icons';
import { api } from '../api.js';
import { DataTable, ErrorBar, Info, Loading, Mono, Page, SelectField, SimpleDialog, useAsync, useUi } from '../components/common.jsx';
import { fmtDate } from '../util.js';

const STATE = {
  ok: { label: 'In sync', color: 'success' },
  missing: { label: 'Missing', color: 'danger' },
  version: { label: 'Wrong version', color: 'danger' },
  differs: { label: 'Files differ', color: 'warning' },
  error: { label: 'Unreadable', color: 'informative' },
};
const StateBadge = ({ s }) => <Badge appearance="tint" color={(STATE[s] || {}).color || 'informative'}>{(STATE[s] || {}).label || s}</Badge>;
const verStr = (v) => (v === null || v === undefined ? '' : ` · v${v & 0xFFFF}/${v >> 16}`);

function DiffDialog({ cell, title, onClose }) {
  const d = cell.diff;
  const list = (label, items, n) => (n ? (
    <div><Text weight="semibold">{label} ({n})</Text><Mono maxHeight={160}>{items.join('\n')}{n > items.length ? `\n… and ${n - items.length} more` : ''}</Mono></div>
  ) : null);
  return (
    <SimpleDialog open wide title={title} onClose={onClose}>
      <Text>{cell.detail}</Text>
      {d ? (
        <>
          {list('Only on the reference (missing here)', d.missing, d.counts.missing)}
          {list('Only on this DC (extra)', d.extra, d.counts.extra)}
          {list('Different content or size', d.changed, d.counts.changed)}
          {!d.counts.missing && !d.counts.extra && !d.counts.changed && <Text>The file lists match; only the GPT.INI version differs.</Text>}
        </>
      ) : null}
    </SimpleDialog>
  );
}

export default function SysvolPage() {
  const [deep, setDeep] = useState(false);
  const [reference, setReference] = useState('');
  const { data, loading, error, reload } = useAsync(() => api.get('/api/sysvol/status', { deep, reference: reference || undefined }), [deep, reference]);
  const [busy, setBusy] = useState(null);
  const [result, setResult] = useState(null);
  const [diff, setDiff] = useState(null);
  const { notify, confirm } = useUi();
  const dcs = data?.dcs || [];
  const ref = data?.reference;

  const doSync = async (items) => {
    // items: [{ item, label, targets: [host] }]
    const lines = items.map((i) => `• ${i.label} → ${i.targets.join(', ')}`).join('\n');
    if (!(await confirm({ title: 'Copy from the reference DC', message: `Copy from ${ref} and make these identical to it (files that only exist on the target are removed):\n${lines}` }))) return;
    setBusy(items.length > 1 ? 'all' : items[0].item);
    const out = [];
    for (const i of items) {
      try { out.push({ label: i.label, ...(await api.post('/api/sysvol/sync', { item: i.item, source: ref, targets: i.targets })) }); }
      catch (e) { out.push({ label: i.label, ok: false, results: [{ host: i.targets.join(', '), ok: false, error: e.message }] }); }
    }
    setBusy(null);
    setResult(out);
    reload();
  };
  const outOfSync = (data?.gpos || []).filter((g) => g.dcs.some((c) => !c.is_reference && ['missing', 'version', 'differs'].includes(c.state)));
  const scriptsTargets = (data?.scripts || []).filter((s) => !s.is_reference && s.state === 'differs').map((s) => s.host);
  const syncAll = () => doSync([
    ...outOfSync.map((g) => ({ item: g.guid, label: g.name, targets: g.dcs.filter((c) => !c.is_reference && ['missing', 'version', 'differs'].includes(c.state)).map((c) => c.host) })),
    ...(scriptsTargets.length ? [{ item: 'scripts', label: 'NETLOGON scripts', targets: scriptsTargets }] : []),
  ]);
  const resetPerms = async (d) => {
    if (!(await confirm({ title: `Reset SYSVOL permissions on ${d.name}`, message: `Runs 'samba-tool ntacl sysvolreset' on ${d.host} over SSH. It re-applies the correct permissions to every file in its SYSVOL. Safe to run; takes up to a few minutes on large SYSVOLs.` }))) return;
    setBusy(`reset:${d.host}`);
    try { await api.post('/api/sysvol/reset-permissions', { host: d.host }); notify.success(`Permissions reset on ${d.name}`); } catch (e) { notify.error(e); } finally { setBusy(null); }
  };

  const dcColumns = dcs.map((d) => ({
    key: d.host, label: <span>{d.name}{d.host === ref && <Badge size="small" appearance="outline" style={{ marginLeft: 4 }}>reference</Badge>}</span>,
    render: (row) => {
      const c = row.dcs.find((x) => x.host === d.host);
      if (!c) return '';
      const clickable = c.diff || c.state !== 'ok';
      return (
        <Tooltip content={c.detail || ''} relationship="label">
          <span onClick={clickable ? (e) => { e.stopPropagation(); setDiff({ cell: c, title: `${row.name} on ${c.dc}` }); } : undefined} style={{ cursor: clickable ? 'pointer' : 'default' }}>
            <StateBadge s={c.state} /><Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>{verStr(c.version)}</Text>
          </span>
        </Tooltip>
      );
    },
  }));

  return (
    <Page title="SYSVOL consistency" description="Compares every domain controller's copy of the Group Policy files and NETLOGON scripts, over SMB as you."
      commands={[
        { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload },
        { label: busy === 'all' ? 'Syncing…' : 'Sync everything out of date', icon: busy === 'all' ? <Spinner size="extra-tiny" /> : <ArrowSwapRegular />, disabled: !!busy || (!outOfSync.length && !scriptsTargets.length), onClick: syncAll },
      ]}>
      <div style={{ display: 'flex', gap: 16, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <SelectField label="Reference copy" value={reference || ref || ''} onChange={setReference}
          options={dcs.map((d) => ({ value: d.host, label: `${d.name}${d.host === data?.pdc ? ' (PDC emulator)' : ''}` }))} />
        <Switch label="Compare file contents (slower)" checked={deep} onChange={(_, d) => setDeep(d.checked)} />
      </div>
      <ErrorBar error={error} />
      {loading && <Loading label={deep ? 'Reading every file on every DC…' : 'Listing SYSVOL on every DC…'} />}
      {data && (
        <>
          <Info intent={data.verdict.state} title={data.verdict.headline}>
            {data.samba_note && (
              <div>Samba does not replicate SYSVOL between domain controllers. GPO changes made in this console (or GPMC) land on one DC only, so copy them to the others here after editing, or set up a scheduled sync (e.g. rsync from the PDC emulator).</div>
            )}
            <div style={{ fontSize: 12, marginTop: 4, color: tokens.colorNeutralForeground3 }}>
              Reference: {ref}{data.pdc && ref === data.pdc ? ' (PDC emulator)' : ''} · {data.deep ? 'contents compared' : 'file names and sizes compared'} · checked {fmtDate(data.checked)}
            </div>
          </Info>
          {data.unreadable.map((u) => <Info key={u.host} intent="warning" title={`Couldn't read SYSVOL on ${u.dc}`}>{u.error}</Info>)}
          {dcs.filter((d) => d.policies_missing).map((d) => (
            <Info key={d.host} intent="error" title={`${d.name} has no Policies folder`}>
              Clients that authenticate against {d.name} get no Group Policy. This is typical for a Samba DC joined without copying SYSVOL. Use "Sync everything out of date", then reset its SYSVOL permissions.
            </Info>
          ))}
          <DataTable rows={data.gpos} getKey={(r) => r.guid} empty="No GPOs"
            columns={[
              { key: 'name', label: 'GPO', render: (r) => <span>{r.name}<Text size={200} block style={{ color: tokens.colorNeutralForeground3 }}>AD version{verStr(r.ad_version)}</Text></span> },
              ...dcColumns,
              { key: 'x', label: '', render: (r) => {
                const targets = r.dcs.filter((c) => !c.is_reference && ['missing', 'version', 'differs'].includes(c.state)).map((c) => c.host);
                return targets.length ? (
                  <Button size="small" icon={busy === r.guid ? <Spinner size="extra-tiny" /> : <ArrowSwapRegular />} disabled={!!busy}
                    onClick={() => doSync([{ item: r.guid, label: r.name, targets }])}>{busy === r.guid ? 'Syncing…' : `Sync from ${ref.split('.')[0]}`}</Button>
                ) : null;
              } },
            ]} />
          <DataTable compact rows={[{ guid: 'scripts', name: 'NETLOGON scripts', dcs: data.scripts }]} getKey={(r) => r.guid}
            columns={[
              { key: 'name', label: 'Logon scripts', render: () => <span>NETLOGON (SYSVOL\scripts)</span> },
              ...dcColumns.map((c) => ({ ...c, render: (row) => {
                const cell = row.dcs.find((x) => x.host === c.key);
                return cell ? <span onClick={() => cell.diff && setDiff({ cell, title: `NETLOGON on ${cell.dc}` })} style={{ cursor: cell.diff ? 'pointer' : 'default' }}><StateBadge s={cell.state} /> <Text size={200}>{cell.files ?? ''} files</Text></span> : '';
              } })),
              { key: 'x', label: '', render: () => (scriptsTargets.length ? <Button size="small" icon={<ArrowSwapRegular />} disabled={!!busy} onClick={() => doSync([{ item: 'scripts', label: 'NETLOGON scripts', targets: scriptsTargets }])}>Sync</Button> : null) },
            ]} />
          {data.orphans.length > 0 && (
            <>
              <Text size={500} weight="semibold">Leftover folders</Text>
              <Text size={200}>GPO folders with no matching GPO in AD, usually left behind when a GPO was deleted while SYSVOL was out of sync. They are not applied to anyone and can be removed by hand.</Text>
              <DataTable compact rows={data.orphans} getKey={(r) => r.host + r.guid}
                columns={[{ key: 'folder', label: 'Folder' }, { key: 'dc', label: 'On DC' }, { key: 'files', label: 'Files' }]} />
            </>
          )}
          <Card>
            <CardHeader header={<Text weight="semibold">SYSVOL permissions</Text>}
              description="Re-applies the correct permissions to a Samba DC's whole SYSVOL (samba-tool ntacl sysvolreset). Run it on a newly joined DC, or if GPOs show access denied." />
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {dcs.filter((d) => d.type !== 'windows').map((d) => (
                <Tooltip key={d.host} relationship="label" content={d.ssh ? `Run sysvolreset on ${d.host}` : 'Needs SSH to this DC (Settings > Domain controllers)'}>
                  <Button icon={busy === `reset:${d.host}` ? <Spinner size="extra-tiny" /> : <ShieldKeyholeRegular />} disabled={!d.ssh || !!busy} onClick={() => resetPerms(d)}>
                    {busy === `reset:${d.host}` ? `Resetting ${d.name}…` : `Reset on ${d.name}`}
                  </Button>
                </Tooltip>
              ))}
            </div>
          </Card>
        </>
      )}
      {diff && <DiffDialog cell={diff.cell} title={diff.title} onClose={() => setDiff(null)} />}
      {result && (
        <SimpleDialog open wide title={result.every((r) => r.ok) ? 'Sync finished' : 'Sync finished with problems'} onClose={() => setResult(null)}>
          <DataTable compact rows={result.flatMap((r) => (r.results || []).map((t) => ({ ...t, label: r.label })))} getKey={(r) => r.label + r.host}
            columns={[
              { key: 'label', label: 'Item' }, { key: 'host', label: 'To' },
              { key: 'ok', label: 'Result', render: (r) => (r.ok ? <Badge appearance="tint" color="success">Done</Badge> : <Badge appearance="tint" color="danger">Failed</Badge>) },
              { key: 'written', label: 'Changes', render: (r) => (r.ok ? `${r.created_dirs || 0} folders, ${r.written || 0} files written, ${r.unchanged || 0} unchanged, ${r.deleted || 0} removed${r.reset ? ' · permissions reset' : ''}` : '') },
              { key: 'error', label: 'Error', render: (r) => <span style={{ color: tokens.colorPaletteRedForeground1 }}>{r.error || r.warning || ''}</span> },
            ]} />
        </SimpleDialog>
      )}
    </Page>
  );
}
