import React, { useEffect, useState } from 'react';
import { Button, DrawerBody, DrawerHeader, DrawerHeaderTitle, OverlayDrawer, Text } from '@fluentui/react-components';
import { AddRegular, ArrowSyncRegular, DismissRegular } from '@fluentui/react-icons';
import { Navigate } from 'react-router-dom';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Page, StatusBadge, TextField, useAsync } from '../components/common.tsx';
import { MailAccountView, NewMailUserDialog, useLinked, useMailOptions } from '../components/MailAccounts.tsx';
import type { MailUser, Provider } from '../components/MailAccounts.tsx';

/** The accounts at Google, or on the mail server. */
export default function MailAccountsPage({ p }: { p: Provider }) {
  const on = useLinked(p);
  const [text, setText] = useState('');
  const [find, setFind] = useState('');
  useEffect(() => { const t = setTimeout(() => setFind(text.trim()), 400); return () => clearTimeout(t); }, [text]);
  const opts = useMailOptions(p, on);
  const q = useAsync(() => (on ? api.get<{ users: MailUser[]; more: boolean }>(`/api/${p}/users`, { q: find }) : null), [p, on, find]);
  const [open, setOpen] = useState<MailUser | null>(null);
  const [add, setAdd] = useState(false);
  const o = opts.data;
  if (!on) return <Navigate to="/" />;
  const reload = () => { q.reload(); opts.reload(); };
  return (
    <Page title={p === 'google' ? 'Google Workspace' : 'Mail server'} description={o ? (o.linked ? `Mailboxes on ${o.name}. People sign in with their AD password.` : `Accounts ${p === 'google' ? 'in' : 'on'} ${o.name}. They are separate from the ones in AD.`) : undefined}
      commands={[o?.create && { label: 'Add an account', icon: <AddRegular />, onClick: () => setAdd(true) }, { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload }]}>
      <ErrorBar error={opts.error} />
      {o?.linked && <Info>A mailbox appears when someone with an email address in AD signs in or gets a message for the first time. To add one, give the AD user an email address.</Info>}
      <div style={{ maxWidth: 360 }}><TextField value={text} onChange={setText} placeholder="Find by name or email" /></div>
      <ErrorBar error={q.error} />
      <DataTable rows={q.data?.users} loading={q.loading && !q.data} getKey={(r) => r.id} onOpen={setOpen} empty="No accounts"
        columns={[
          { key: 'displayName', label: 'Name', primary: true },
          { key: 'address', label: 'Address' },
          ...(p === 'google' ? [{ key: 'org_unit', label: 'Organizational unit' }] : [{ key: 'used', label: 'Mail stored', render: (r: MailUser) => `${((r.used || 0) / 1e6).toFixed(1)} MB` }]),
          { key: 'enabled', label: 'Status', render: (r) => <StatusBadge ok={r.enabled} okText="Can sign in" badText="Blocked" />, sort: (r) => (r.enabled ? 1 : 0) },
          { key: 'admin', label: 'Role', render: (r) => (r.admin ? 'Administrator' : '') },
        ]} />
      {q.data?.more && <Text size={200}>Only the first {q.data.users.length} are shown. Search to find others.</Text>}
      {add && <NewMailUserDialog p={p} onClose={() => setAdd(false)} onDone={reload} />}
      {open && (
        <OverlayDrawer open onOpenChange={(_, d) => { if (!d.open) setOpen(null); }} position="end" size="large" style={{ width: 'min(760px, 100vw)' }}>
          <DrawerHeader><DrawerHeaderTitle action={<Button appearance="subtle" icon={<DismissRegular />} onClick={() => setOpen(null)} aria-label="Close" />}>{open.displayName}</DrawerHeaderTitle></DrawerHeader>
          <DrawerBody><MailAccountView p={p} id={open.id} onChanged={reload} /></DrawerBody>
        </OverlayDrawer>
      )}
    </Page>
  );
}
