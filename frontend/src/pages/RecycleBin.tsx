import React, { useState } from 'react';
import { Button, Input } from '@fluentui/react-components';
import { ArrowUndoRegular, ArrowSyncRegular, SearchRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, OuPicker, Page, SimpleDialog, useAsync, useUi } from '../components/common.tsx';
import { fmtDate, ouPath } from '../util.ts';

const STATES: Record<string, string> = { recycled: 'Recycled (not restorable)', tombstone: 'Tombstone (attributes lost)', deleted: 'Restorable' };

interface Deleted {
  dn: string;
  name: string;
  objectClass: string;
  sAMAccountName?: string;
  lastKnownParent: string;
  deleted: string;
  state: string;
}

export default function RecycleBin() {
  const [q, setQ] = useState('');
  const { data, loading, error, reload } = useAsync(() => api.get<Deleted[]>('/api/domain/deleted', { q }), [q]);
  const info = useAsync(() => api.get('/api/domain/info'), []);
  const [sel, setSel] = useState(new Set<string>());
  const [restore, setRestore] = useState<string[] | null>(null);
  const [target, setTarget] = useState('');
  const { notify, confirm } = useUi();

  const doRestore = async () => {
    let ok = 0;
    for (const dn of restore || []) {
      try { await api.post('/api/domain/deleted/restore', { dn, target }); ok++; } catch (e) { notify.error(e); }
    }
    if (ok) notify.success(`Restored ${ok} object(s)`);
    setRestore(null); setTarget(''); setSel(new Set()); reload();
  };
  const enable = async () => {
    if (!(await confirm({ title: 'Enable AD Recycle Bin', message: 'Enabling the Recycle Bin is irreversible. It requires forest functional level 2008 R2 or newer.' }))) return;
    try { await api.post('/api/domain/recycle-bin/enable'); notify.success('Recycle Bin enabled'); info.reload(); } catch (e) { notify.error(e); }
  };

  return (
    <Page title="Deleted objects" description="Restore deleted users, groups, computers and OUs from the AD Recycle Bin."
      commands={[
        { label: 'Restore', icon: <ArrowUndoRegular />, disabled: !sel.size, onClick: () => setRestore([...sel]) },
        { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload },
      ]}>
      {info.data && !info.data.recycle_bin && (
        <Info intent="warning" title="AD Recycle Bin is not enabled">
          Deleted objects are tombstones: most attributes (and group memberships) are lost on restore. <Button size="small" onClick={enable}>Enable Recycle Bin</Button>
        </Info>
      )}
      <Input contentBefore={<SearchRegular />} placeholder="Search deleted objects" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 300 }} />
      <ErrorBar error={error} />
      <DataTable rows={data} loading={loading} selection={sel} onSelectionChange={setSel} empty="No deleted objects"
        columns={[
          { key: 'name', label: 'Name' },
          { key: 'objectClass', label: 'Type' },
          { key: 'sAMAccountName', label: 'Account' },
          { key: 'lastKnownParent', label: 'Original location', render: (r) => ouPath(r.lastKnownParent) },
          { key: 'deleted', label: 'Deleted', render: (r) => fmtDate(r.deleted) },
          { key: 'state', label: 'State', render: (r) => (STATES[r.state] || r.state) },
        ]} />
      {restore && (
        <SimpleDialog open title={`Restore ${restore.length} object(s)`} onClose={() => setRestore(null)}
          actions={<><Button appearance="primary" onClick={doRestore}>Restore</Button><Button onClick={() => setRestore(null)}>Cancel</Button></>}>
          <OuPicker label="Restore to (optional)" value={target} onChange={setTarget} hint="Leave empty to restore to the original location" />
        </SimpleDialog>
      )}
    </Page>
  );
}
