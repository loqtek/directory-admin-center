import React, { useEffect, useState } from 'react';
import { Badge, Input } from '@fluentui/react-components';
import { ArrowSyncRegular, ArrowDownloadRegular, SearchRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Mono, Page, SimpleDialog, useAsync } from '../components/common.tsx';
import { fmtTs } from '../util.ts';

interface AuditEntry {
  id: number;
  ts: number;
  actor: string;
  actor_type: string;
  dc: string;
  action: string;
  target: string;
  success: boolean;
  details?: unknown;
}

export default function Audit() {
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [actor, setActor] = useState('');
  const { data, loading, error, reload } = useAsync(() => api.get<AuditEntry[]>('/api/settings/audit', { q: query, actor, limit: 2000 }), [query, actor]);
  const [open, setOpen] = useState<AuditEntry | null>(null);
  useEffect(() => { const t = setTimeout(() => setQuery(q), 350); return () => clearTimeout(t); }, [q]);
  return (
    <Page title="Audit log" description="Every change made through this console, who made it and on which DC. Changes are also attributed to the signed-in user in AD itself."
      commands={[
        { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload },
        { label: 'Export CSV', icon: <ArrowDownloadRegular />, onClick: () => { window.location.href = `/api/settings/audit/export${api.q({ q: query, actor })}`; } },
      ]}>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Input contentBefore={<SearchRegular />} placeholder="Search action, target, details" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 320 }} />
        <Input placeholder="Actor" value={actor} onChange={(e) => setActor(e.target.value)} />
      </div>
      <ErrorBar error={error} />
      <DataTable rows={data} loading={loading} getKey={(r) => r.id} onOpen={setOpen}
        columns={[
          { key: 'ts', label: 'Time', render: (r) => fmtTs(r.ts), primary: true },
          { key: 'actor', label: 'Actor', render: (r) => <span>{r.actor}{r.actor_type === 'local' && <Badge size="small" appearance="outline" style={{ marginLeft: 4 }}>local</Badge>}</span> },
          { key: 'action', label: 'Action' },
          { key: 'target', label: 'Target' },
          { key: 'dc', label: 'DC' },
          { key: 'success', label: 'Result', render: (r) => <Badge appearance="tint" color={r.success ? 'success' : 'danger'}>{r.success ? 'Success' : 'Failed'}</Badge> },
        ]} />
      {open && (
        <SimpleDialog open wide title={`${open.action} — ${fmtTs(open.ts)}`} onClose={() => setOpen(null)}>
          <Mono>{JSON.stringify(open, null, 2)}</Mono>
        </SimpleDialog>
      )}
    </Page>
  );
}
