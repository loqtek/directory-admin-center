import React, { useEffect, useState } from 'react';
import { Badge, Button, Card, CardHeader, DrawerBody, DrawerHeader, DrawerHeaderTitle, OverlayDrawer, Text, tokens } from '@fluentui/react-components';
import { AddRegular, ArrowSyncRegular, DismissRegular } from '@fluentui/react-icons';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../App.tsx';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Page, TextField, useAsync } from '../components/common.tsx';
import { MsAccountView, MsStateBadge, NewMsUserDialog, useMsOptions } from '../components/M365.tsx';
import type { MsUser } from '../components/M365.tsx';

/** Accounts in the connected Microsoft 365 tenant. */
export default function Microsoft() {
  const { me } = useAuth();
  const nav = useNavigate();
  const on = !!me.m365;
  const [text, setText] = useState('');
  const [find, setFind] = useState('');
  useEffect(() => { const t = setTimeout(() => setFind(text.trim()), 400); return () => clearTimeout(t); }, [text]);
  const opts = useMsOptions(on);
  const q = useAsync(() => (on ? api.get<{ users: MsUser[]; more: boolean }>('/api/m365/users', { q: find }) : null), [on, find]);
  const [open, setOpen] = useState<MsUser | null>(null);
  const [add, setAdd] = useState(false);
  const o = opts.data;
  const reload = () => { q.reload(); opts.reload(); };
  if (!on) {
    return (
      <Page title="Microsoft 365">
        <Info title="Not connected">
          Connect your Microsoft 365 tenant to create email accounts together with AD users, assign licences, reset passwords and block sign-in.{' '}
          {(me.permissions || []).includes('settings.manage') ? <Button size="small" onClick={() => nav('/settings/microsoft')}>Connect it</Button> : 'An administrator can do that under Settings.'}
        </Info>
      </Page>
    );
  }
  return (
    <Page title="Microsoft 365" description={o ? `Accounts in ${o.org}. They are separate from the ones in AD.` : 'Accounts in your Microsoft 365 tenant.'}
      commands={[{ label: 'Add a user', icon: <AddRegular />, onClick: () => setAdd(true) }, { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload }]}>
      <ErrorBar error={opts.error} />
      {o?.synced && <Info title="This tenant is synced from an on-premises AD">Entra Connect creates the Microsoft accounts of AD users. Create people in AD, and assign their licences here once they appear.</Info>}
      {!!o?.licences.length && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(230px, 1fr))', gap: 12 }}>
          {o.licences.map((l) => (
            <Card key={l.id} size="small"><CardHeader header={<Text weight="semibold">{l.name}</Text>} description={`${l.used} of ${l.total} used`} action={l.available < 1 ? <Badge appearance="tint" color="warning">None left</Badge> : undefined} /></Card>
          ))}
        </div>
      )}
      <div style={{ maxWidth: 360 }}><TextField value={text} onChange={setText} placeholder="Find by name or email" /></div>
      <ErrorBar error={q.error} />
      <DataTable rows={q.data?.users} loading={q.loading && !q.data} getKey={(r) => r.id} onOpen={setOpen} empty="No accounts"
        columns={[
          { key: 'displayName', label: 'Name', primary: true },
          { key: 'userPrincipalName', label: 'Sign-in name' },
          { key: 'licences', label: 'Licences', render: (r) => r.licences.map((l) => l.name).join(', ') || <Text style={{ color: tokens.colorNeutralForeground3 }}>None</Text>, sort: (r) => r.licences.length },
          { key: 'enabled', label: 'Status', render: (r) => <MsStateBadge u={r} />, sort: (r) => (r.enabled ? 1 : 0) },
          { key: 'kind', label: 'Type', render: (r) => (r.guest ? 'Guest' : r.synced ? 'Synced from AD' : 'Cloud'), sort: (r) => `${r.guest}${r.synced}` },
        ]} />
      {q.data?.more && <Text size={200}>Only the first {q.data.users.length} are shown. Search to find others.</Text>}
      {add && <NewMsUserDialog onClose={() => setAdd(false)} onDone={reload} />}
      {open && (
        <OverlayDrawer open onOpenChange={(_, d) => { if (!d.open) setOpen(null); }} position="end" size="large" style={{ width: 'min(760px, 100vw)' }}>
          <DrawerHeader><DrawerHeaderTitle action={<Button appearance="subtle" icon={<DismissRegular />} onClick={() => setOpen(null)} aria-label="Close" />}>{open.displayName}</DrawerHeaderTitle></DrawerHeader>
          <DrawerBody><MsAccountView id={open.id} onChanged={reload} /></DrawerBody>
        </OverlayDrawer>
      )}
    </Page>
  );
}
