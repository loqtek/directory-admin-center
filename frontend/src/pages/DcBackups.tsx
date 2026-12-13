import React, { useEffect, useState } from 'react';
import { Badge, Button, Card, CardHeader, Field, Input, Spinner, Switch, Text, Tooltip, tokens } from '@fluentui/react-components';
import { ArrowSyncRegular, ArrowDownloadRegular, DeleteRegular, SaveRegular, ArchiveRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Loading, Mono, Page, SelectField, useAsync, useUi } from '../components/common.tsx';
import { fmtDate } from '../util.ts';

const fmtSize = (n: number) => (n > 1073741824 ? `${(n / 1073741824).toFixed(2)} GB` : n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.round(n / 1024)} KB`);

interface Schedule {
  enabled: boolean;
  dc_id: number | null;
  time: string;
  keep: number | string;
  snapshot_enabled: boolean;
  snapshot_keep: number | string;
  last_backup?: string;
  last_snapshot?: string;
  last_error?: string;
}

interface Backup {
  id: number;
  created: string;
  dc: string;
  domain: string;
  size: number;
  samba_version: string;
  sha256: string;
  scheduled?: boolean;
}

interface BackupsPage {
  settings: Schedule;
  dcs: { id: number; name: string; domain: string; type: string; ssh: boolean }[];
  backups: Backup[];
  service_account: boolean;
}

export default function DcBackups() {
  const { data, loading, error, reload } = useAsync(() => api.get<BackupsPage>('/api/dcbackups'), []);
  const [s, setS] = useState<Schedule | null>(null);
  const [runDc, setRunDc] = useState('');
  const [busy, setBusy] = useState('');
  const { notify, confirm } = useUi();
  useEffect(() => { if (data) { setS(data.settings); if (!runDc) { const d = data.dcs.find((x) => x.ssh && x.type !== 'windows'); if (d) setRunDc(String(d.id)); } } }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const eligible = (data?.dcs || []).filter((d) => d.ssh && d.type !== 'windows');
  const run = async () => {
    setBusy('run');
    notify.info('Backup started', 'samba-tool is backing up the DC; this can take a few minutes on large domains.');
    try { const m = await api.post('/api/dcbackups/run', { dc_id: +runDc }); notify.success(`Backup of ${m.dc} saved`, `${fmtSize(m.size)} in ${m.seconds} s`); reload(); } catch (e) { notify.error(e); } finally { setBusy(''); }
  };
  const save = async () => {
    if (!s) return;
    setBusy('save');
    try { await api.put('/api/dcbackups/settings', { ...s, dc_id: s.dc_id ? +s.dc_id : null, keep: +s.keep, snapshot_keep: +s.snapshot_keep }); notify.success('Schedule saved'); reload(); } catch (e) { notify.error(e); } finally { setBusy(''); }
  };
  const del = async (b: Backup) => {
    if (!(await confirm({ title: 'Delete backup', message: `Delete the backup of ${b.dc} from ${fmtDate(b.created)}? This can't be undone.`, danger: true }))) return;
    try { await api.del(`/api/dcbackups/${b.id}`); reload(); } catch (e) { notify.error(e); }
  };
  return (
    <Page title="DC backups" description="Full backups of a domain controller's database for disaster recovery: everything, including password hashes."
      commands={[{ label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload }]}>
      <ErrorBar error={error} />
      {loading && !data && <Loading />}
      {data && s && (
        <>
          <Info title="Snapshot or backup?">
            Use <b>Configuration snapshots</b> to compare and undo changes (deleted users, edited GPOs, DNS). Use a <b>DC backup</b> when
            every DC is lost: restoring it builds a new DC for the same domain with all accounts and passwords. Backups are encrypted in
            the console's data volume; keep copies elsewhere too (download them, or back up the volume).
          </Info>
          <Card>
            <CardHeader header={<Text weight="semibold">Back up now</Text>} description="Runs 'samba-tool domain backup offline' on the DC over SSH (safe while it is running) and copies the archive here." />
            {eligible.length ? (
              <div style={{ display: 'flex', gap: 12, alignItems: 'flex-end', flexWrap: 'wrap' }}>
                <SelectField label="Domain controller" value={runDc} onChange={setRunDc} options={eligible.map((d) => ({ value: String(d.id), label: `${d.name} (${d.domain})` }))} />
                <Button appearance="primary" icon={busy === 'run' ? <Spinner size="extra-tiny" /> : <ArchiveRegular />} disabled={!!busy || !runDc} onClick={run}>{busy === 'run' ? 'Backing up…' : 'Back up now'}</Button>
              </div>
            ) : <Info intent="warning">Needs a Samba DC with SSH configured (Settings &gt; Domain controllers). Windows DCs: use Windows Server Backup (system state).</Info>}
          </Card>
          <Card>
            <CardHeader header={<Text weight="semibold">Schedule</Text>} description="Runs once a day at the given time (UTC). Older scheduled copies beyond the number to keep are deleted; manual ones are kept." />
            <Switch label="Daily DC backup" checked={!!s.enabled} onChange={(_, d) => setS({ ...s, enabled: !!d.checked })} />
            <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
              <SelectField label="Back up" value={s.dc_id ? String(s.dc_id) : ''} onChange={(v) => setS({ ...s, dc_id: Number(v) })} options={eligible.map((d) => ({ value: String(d.id), label: d.name }))} />
              <Field label="At (UTC)"><Input type="time" value={s.time} onChange={(e) => setS({ ...s, time: e.target.value })} /></Field>
              <Field label="Keep (days)"><Input type="number" min={1} value={String(s.keep)} onChange={(e) => setS({ ...s, keep: e.target.value })} style={{ width: 100 }} /></Field>
            </div>
            <Switch label="Daily configuration snapshot (runs as the service account)" checked={!!s.snapshot_enabled} disabled={!data.service_account}
              onChange={(_, d) => setS({ ...s, snapshot_enabled: !!d.checked })} />
            {!data.service_account && <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>Configure a service account to enable scheduled snapshots.</Text>}
            <Field label="Keep scheduled snapshots"><Input type="number" min={1} value={String(s.snapshot_keep)} onChange={(e) => setS({ ...s, snapshot_keep: e.target.value })} style={{ width: 100 }} /></Field>
            <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>
              Last backup: {s.last_backup ? fmtDate(s.last_backup) : 'never'} · last snapshot: {s.last_snapshot ? fmtDate(s.last_snapshot) : 'never'}
            </Text>
            {s.last_error && <Info intent="error" title="Last scheduled run failed">{s.last_error}</Info>}
            <div><Button appearance="primary" icon={busy === 'save' ? <Spinner size="extra-tiny" /> : <SaveRegular />} disabled={!!busy} onClick={save}>Save schedule</Button></div>
          </Card>
          <DataTable rows={data.backups} getKey={(r) => r.id} empty="No backups yet"
            columns={[
              { key: 'created', label: 'Taken', render: (r) => fmtDate(r.created) },
              { key: 'dc', label: 'DC', render: (r) => <span>{r.dc}{r.scheduled && <Badge size="small" appearance="outline" style={{ marginLeft: 6 }}>scheduled</Badge>}</span> },
              { key: 'domain', label: 'Domain' },
              { key: 'size', label: 'Size', render: (r) => fmtSize(r.size) },
              { key: 'samba_version', label: 'Samba' },
              { key: 'sha256', label: 'SHA-256', render: (r) => <Tooltip content={r.sha256} relationship="label"><code style={{ fontSize: 11 }}>{r.sha256.slice(0, 12)}…</code></Tooltip> },
              { key: 'x', label: '', render: (r) => (
                <span style={{ display: 'inline-flex' }}>
                  <Tooltip content="Download (decrypted .tar.bz2): store it somewhere safe, it contains password hashes" relationship="label">
                    <Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={() => { window.location.href = `/api/dcbackups/${r.id}/download`; }} />
                  </Tooltip>
                  <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => del(r)} />
                </span>
              ) },
            ]} />
          <Card>
            <CardHeader header={<Text weight="semibold">How to restore (disaster recovery)</Text>} />
            <Text>On a fresh Linux host with the <b>same Samba version</b>, named like the DC you want to bring back (or a new name):</Text>
            <Mono>{`samba-tool domain backup restore \\
    --backup-file=samba-backup-<realm>-<date>.tar.bz2 \\
    --newservername=DC1 --targetdir=/var/lib/samba-restored
samba -s /var/lib/samba-restored/etc/smb.conf`}</Mono>
            <Text size={200}>This creates a new DC holding the whole domain. Use it when all DCs are lost; then add more DCs by joining them to it. Don't run it next to surviving DCs of the same domain; rejoin them or recover from a surviving DC instead.</Text>
          </Card>
        </>
      )}
    </Page>
  );
}
