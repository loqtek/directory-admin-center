import React, { useEffect, useMemo, useState } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import { Badge, Dropdown, Input, Option, Switch } from '@fluentui/react-components';
import {
  AddRegular, ArrowSyncRegular, DeleteRegular, KeyRegular, LockOpenRegular, ArrowMoveRegular, CheckmarkRegular,
  ProhibitedRegular, ArrowDownloadRegular, SearchRegular, PersonDeleteRegular, ArrowCounterclockwiseRegular,
} from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, OuPicker, Page, StatusBadge, useAsync, useUi } from '../components/common.tsx';
import type { Column, Command } from '../components/common.tsx';
import ObjectPanel from '../components/ObjectPanel.tsx';
import {
  DeleteDialog, MoveDialog, NewComputerDialog, NewContactDialog, NewGroupDialog, NewOuDialog, NewUserDialog, ResetPasswordDialog,
} from '../components/dialogs.tsx';
import { dnName, download, fmtDate, ouPath, toCsv } from '../util.ts';

export type ObjectKind = 'user' | 'group' | 'computer' | 'contact' | 'ou';

/** A row of /api/list/{kind}: the common fields plus whatever that kind lists. */
interface ListRow {
  dn: string;
  name: string;
  ou?: string;
  [attr: string]: any;
}

interface KindConfig {
  title: string;
  description: string;
  add: string;
  statuses?: boolean;
  columns: Column<ListRow>[];
}

const STATUS_LABEL: Record<string, string> = { all: 'All', enabled: 'Enabled', disabled: 'Disabled', locked: 'Locked out', neverexpires: 'Password never expires' };

const CONFIG: Record<ObjectKind, KindConfig> = {
  user: {
    title: 'Active users', description: 'Create, edit and manage user accounts.', add: 'Add a user', statuses: true,
    columns: [
      { key: 'displayName', label: 'Display name', primary: true, render: (r) => r.displayName || r.name, sort: (r) => (r.displayName || r.name).toLowerCase() },
      { key: 'userPrincipalName', label: 'Username', render: (r) => r.userPrincipalName || r.sAMAccountName },
      { key: 'status', label: 'Status', render: (r) => <span style={{ display: 'inline-flex', gap: 4 }}><StatusBadge ok={r.enabled} />{r.locked && <Badge appearance="tint" color="danger">Locked</Badge>}</span>, sort: (r) => (r.enabled ? 0 : 1) + (r.locked ? 2 : 0), csv: (r) => (r.enabled ? 'Enabled' : 'Disabled') + (r.locked ? ' Locked' : '') },
      { key: 'title', label: 'Title' },
      { key: 'department', label: 'Department' },
      { key: 'ou', label: 'Location', render: (r) => ouPath(r.ou || '') },
      { key: 'lastLogon', label: 'Last sign-in', render: (r) => fmtDate(r.lastLogon) },
    ],
  },
  group: {
    title: 'Groups', description: 'Security and distribution groups.', add: 'Add a group',
    columns: [
      { key: 'name', label: 'Group name', primary: true },
      { key: 'type', label: 'Type', render: (r) => `${r.scope} ${r.security ? 'security' : 'distribution'}`, csv: (r) => `${r.scope} ${r.security ? 'security' : 'distribution'}` },
      { key: 'memberCount', label: 'Members' },
      { key: 'mail', label: 'Email' },
      { key: 'description', label: 'Description' },
      { key: 'ou', label: 'Location', render: (r) => ouPath(r.ou || '') },
    ],
  },
  computer: {
    title: 'Computers', description: 'Domain-joined computers and servers.', add: 'Pre-stage computer', statuses: true,
    columns: [
      { key: 'name', label: 'Name', primary: true },
      { key: 'dNSHostName', label: 'DNS name' },
      { key: 'operatingSystem', label: 'Operating system', render: (r) => `${r.operatingSystem || ''} ${r.operatingSystemVersion || ''}` },
      { key: 'status', label: 'Status', render: (r) => <StatusBadge ok={r.enabled} />, sort: (r) => (r.enabled ? 0 : 1), csv: (r) => (r.enabled ? 'Enabled' : 'Disabled') },
      { key: 'lastLogon', label: 'Last seen', render: (r) => fmtDate(r.lastLogon) },
      { key: 'ou', label: 'Location', render: (r) => ouPath(r.ou || '') },
    ],
  },
  contact: {
    title: 'Contacts', description: 'Mail contacts and external people.', add: 'Add a contact',
    columns: [
      { key: 'displayName', label: 'Display name', primary: true, render: (r) => r.displayName || r.name },
      { key: 'mail', label: 'Email' },
      { key: 'company', label: 'Company' },
      { key: 'telephoneNumber', label: 'Phone' },
      { key: 'ou', label: 'Location', render: (r) => ouPath(r.ou || '') },
    ],
  },
  ou: {
    title: 'Organizational units', description: 'OUs organize objects and are where Group Policy is linked.', add: 'Add an OU',
    columns: [
      { key: 'path', label: 'Path', primary: true, render: (r) => ouPath(r.dn), sort: (r) => ouPath(r.dn) },
      { key: 'description', label: 'Description' },
      { key: 'gpoLinks', label: 'Linked GPOs' },
      { key: 'blockInheritance', label: 'Blocks inheritance', render: (r) => (r.blockInheritance ? 'Yes' : '') },
    ],
  },
};

export default function ObjectsPage({ kind }: { kind: ObjectKind }) {
  const cfg = CONFIG[kind];
  const [params, setParams] = useSearchParams();
  const nav = useNavigate();
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [status, setStatus] = useState('all');
  const [base, setBase] = useState('');
  const [sel, setSel] = useState(new Set<string>());
  const [open, setOpen] = useState<string | null>(params.get('open') || null);
  const [dialog, setDialog] = useState<'new' | 'reset' | 'move' | 'delete' | null>(null);
  const { notify, confirm } = useUi();
  const { data, loading, error, reload } = useAsync(() => api.get<ListRow[]>(`/api/list/${kind}`, { q: query, status, base }), [kind, query, status, base]);
  useEffect(() => { const t = setTimeout(() => setQuery(q), 350); return () => clearTimeout(t); }, [q]);
  useEffect(() => { const o = params.get('open'); if (o) setOpen(o); }, [params]);
  useEffect(() => { setSel(new Set()); }, [data]);

  const selected = [...sel];
  const bulk = async (url: string, body: object, msg: string) => {
    try {
      const r = await api.post<{ results?: { dn: string; ok: boolean; error?: string }[] }>(url, body);
      const failed = (r.results || []).filter((x) => !x.ok);
      if (failed.length) notify.error(new Error(failed.map((f) => `${dnName(f.dn)}: ${f.error}`).join('\n')), `${failed.length} failed`);
      else notify.success(msg);
      reload();
    } catch (e) { notify.error(e); }
  };

  const commands: Command[] = [
    { label: cfg.add, icon: <AddRegular />, onClick: () => setDialog('new') },
    { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload },
    '-',
    kind === 'user' && { label: 'Reset password', icon: <KeyRegular />, disabled: selected.length !== 1, onClick: () => setDialog('reset') },
    (kind === 'user' || kind === 'computer') && { label: 'Enable', icon: <CheckmarkRegular />, disabled: !selected.length, onClick: () => bulk('/api/accounts/enable', { dns: selected, enabled: true }, 'Enabled') },
    (kind === 'user' || kind === 'computer') && { label: 'Disable', icon: <ProhibitedRegular />, disabled: !selected.length, onClick: async () => { if (await confirm({ title: 'Disable accounts', message: `Disable ${selected.length} account(s)? They will be signed out of new sessions.` })) bulk('/api/accounts/enable', { dns: selected, enabled: false }, 'Disabled'); } },
    kind === 'user' && { label: 'Unlock', icon: <LockOpenRegular />, disabled: !selected.length, onClick: () => bulk('/api/users/unlock', { dns: selected }, 'Unlocked') },
    kind === 'user' && { label: 'Offboard', icon: <PersonDeleteRegular />, disabled: selected.length !== 1, onClick: () => nav(`/macros/offboard?user=${encodeURIComponent(selected[0])}`) },
    kind === 'computer' && { label: 'Reset account', icon: <ArrowCounterclockwiseRegular />, disabled: !selected.length, onClick: async () => { if (await confirm({ title: 'Reset computer account', message: 'The computer will need to be re-joined to the domain.' })) bulk('/api/computers/reset', { dns: selected }, 'Computer account reset'); } },
    { label: 'Move', icon: <ArrowMoveRegular />, disabled: !selected.length, onClick: () => setDialog('move') },
    { label: 'Delete', icon: <DeleteRegular />, disabled: !selected.length, onClick: () => setDialog('delete') },
    '-',
    { label: 'Export', icon: <ArrowDownloadRegular />, disabled: !data?.length, onClick: () => download(`${kind}s.csv`, toCsv(data || [], [...cfg.columns, { key: 'dn', label: 'DistinguishedName' }])) },
  ];

  const rows = useMemo(() => data || [], [data]);

  return (
    <Page title={cfg.title} description={cfg.description} commands={commands}>
      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
        <Input contentBefore={<SearchRegular />} placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 280 }} />
        {cfg.statuses && (
          <Dropdown value={STATUS_LABEL[status]} selectedOptions={[status]} onOptionSelect={(_, d) => setStatus(d.optionValue || 'all')} style={{ minWidth: 160 }}>
            <Option value="all">All</Option>
            <Option value="enabled">Enabled</Option>
            <Option value="disabled">Disabled</Option>
            {kind === 'user' && <Option value="locked">Locked out</Option>}
            {kind === 'user' && <Option value="neverexpires">Password never expires</Option>}
          </Dropdown>
        )}
        <div style={{ minWidth: 300 }}><OuPicker label="" value={base} onChange={setBase} /></div>
        {base && <Switch label="Clear location filter" checked onChange={() => setBase('')} />}
      </div>
      <ErrorBar error={error} />
      <DataTable rows={rows} columns={cfg.columns} loading={loading} selection={sel} onSelectionChange={setSel} onOpen={(r) => setOpen(r.dn)} />
      {open && <ObjectPanel dn={open} open onClose={() => { setOpen(null); if (params.get('open')) setParams({}); }} onChanged={reload} />}
      {dialog === 'new' && kind === 'user' && <NewUserDialog open defaultParent={base} onClose={() => setDialog(null)} onDone={reload} />}
      {dialog === 'new' && kind === 'group' && <NewGroupDialog open defaultParent={base} onClose={() => setDialog(null)} onDone={reload} />}
      {dialog === 'new' && kind === 'computer' && <NewComputerDialog open defaultParent={base} onClose={() => setDialog(null)} onDone={reload} />}
      {dialog === 'new' && kind === 'contact' && <NewContactDialog open defaultParent={base} onClose={() => setDialog(null)} onDone={reload} />}
      {dialog === 'new' && kind === 'ou' && <NewOuDialog open defaultParent={base} onClose={() => setDialog(null)} onDone={reload} />}
      {dialog === 'reset' && <ResetPasswordDialog dn={selected[0]} open onClose={() => setDialog(null)} onDone={reload} />}
      {dialog === 'move' && <MoveDialog dns={selected} open onClose={() => setDialog(null)} onDone={reload} />}
      {dialog === 'delete' && <DeleteDialog dns={selected} open onClose={() => setDialog(null)} onDone={reload} />}
    </Page>
  );
}
