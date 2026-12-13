import React, { useState } from 'react';
import { Badge, Button, Checkbox, Spinner, Text, Tooltip, tokens } from '@fluentui/react-components';
import { AddRegular, DeleteRegular, SaveRegular, CopyRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Loading, SimpleDialog, TextField, useAsync, useUi } from './common.tsx';

export interface Role {
  id: string;
  name: string;
  description: string;
  permissions: string[];
  builtin?: boolean;
  local_users?: number;
}

export interface PermissionGroup {
  name: string;
  permissions: { id: string; label: string; description?: string }[];
}

function RoleEditor({ role, groups, onClose, onSaved }: { role: Role; groups: PermissionGroup[]; onClose: () => void; onSaved: () => void }) {
  const [v, setV] = useState({ ...role, permissions: [...(role.permissions || [])] });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const locked = role.id === 'admin';
  const has = (p: string) => v.permissions.includes(p);
  const toggle = (p: string, on: boolean) => setV({ ...v, permissions: on ? [...v.permissions, p] : v.permissions.filter((x) => x !== p) });
  const toggleGroup = (g: PermissionGroup, on: boolean) => {
    const ids = g.permissions.map((p) => p.id);
    setV({ ...v, permissions: on ? [...new Set([...v.permissions, ...ids])] : v.permissions.filter((x) => !ids.includes(x)) });
  };
  const save = async () => {
    setBusy(true); setErr(null);
    try { await api.post('/api/settings/roles', { id: role.id || '', name: v.name, description: v.description, permissions: v.permissions }); onSaved(); onClose(); } catch (e) { setErr(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open wide title={role.id ? `Role: ${role.name}` : 'New role'} onClose={onClose}
      actions={<>{!locked && <Button appearance="primary" icon={busy ? <Spinner size="extra-tiny" /> : <SaveRegular />} disabled={busy || !v.name} onClick={save}>Save</Button>}<Button onClick={onClose}>{locked ? 'Close' : 'Cancel'}</Button></>}>
      {locked && <Info>The Admin role always has every permission.</Info>}
      {!role.builtin && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
          <TextField label="Name" required value={v.name} onChange={(x) => setV({ ...v, name: x })} placeholder="Helpdesk" />
          <TextField label="Description" value={v.description} onChange={(x) => setV({ ...v, description: x })} placeholder="Password resets and unlocks" />
        </div>
      )}
      <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>
        Everyone with a role can browse the directory. These permissions decide what they can change. They apply to local and single sign-on users,
        who work through the service account; people signed in with their own AD account are governed by AD itself.
      </Text>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 16 }}>
        {groups.map((g) => {
          const all = g.permissions.every((p) => has(p.id));
          const some = g.permissions.some((p) => has(p.id));
          return (
            <div key={g.name} style={{ border: `1px solid ${tokens.colorNeutralStroke2}`, borderRadius: 4, padding: '8px 12px' }}>
              <Checkbox disabled={locked} checked={all ? true : some ? 'mixed' : false} onChange={(_, d) => toggleGroup(g, !!d.checked)} label={<Text weight="semibold">{g.name}</Text>} />
              {g.permissions.map((p) => (
                <div key={p.id} style={{ paddingLeft: 24 }}>
                  <Checkbox disabled={locked} checked={has(p.id)} onChange={(_, d) => toggle(p.id, !!d.checked)}
                    label={<span>{p.label}{p.description && <Text block size={200} style={{ color: tokens.colorNeutralForeground3 }}>{p.description}</Text>}</span>} />
                </div>
              ))}
            </div>
          );
        })}
      </div>
      <ErrorBar error={err} />
    </SimpleDialog>
  );
}

export default function RolesSettings() {
  const { data, loading, error, reload } = useAsync(() => api.get<{ roles: Role[]; groups: PermissionGroup[] }>('/api/settings/roles'), []);
  const [edit, setEdit] = useState<Role | null>(null);
  const { notify, confirm } = useUi();
  if (loading && !data) return <Loading />;
  if (error || !data) return <ErrorBar error={error} />;
  const total = data.groups.reduce((n, g) => n + g.permissions.length, 0);
  const del = async (r: Role) => {
    if (!(await confirm({ title: 'Delete role', message: `Delete the role '${r.name}'?`, danger: true }))) return;
    try { await api.del(`/api/settings/roles/${r.id}`); reload(); } catch (e) { notify.error(e); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <Info>Roles decide what <b>local</b> and <b>single sign-on</b> users may change. Assign them in Local users, or map SSO groups to them in Single sign-on.</Info>
      <div><Button appearance="primary" icon={<AddRegular />} onClick={() => setEdit({ id: '', name: '', description: '', permissions: [], builtin: false })}>New role</Button></div>
      <DataTable rows={data.roles} getKey={(r) => r.id} onOpen={setEdit}
        columns={[
          { key: 'name', label: 'Role', primary: true, render: (r) => <span>{r.name}{r.builtin && <Badge size="small" appearance="outline" style={{ marginLeft: 6 }}>built-in</Badge>}</span> },
          { key: 'description', label: 'Description' },
          { key: 'permissions', label: 'Permissions', render: (r) => (r.permissions.length === total ? 'All' : `${r.permissions.length} of ${total}`) },
          { key: 'local_users', label: 'Local users', render: (r) => r.local_users || '' },
          { key: 'x', label: '', render: (r) => (
            <span style={{ display: 'inline-flex' }}>
              <Tooltip content="Duplicate" relationship="label"><Button size="small" appearance="subtle" icon={<CopyRegular />} onClick={() => setEdit({ id: '', name: `${r.name} (copy)`, description: r.description, permissions: r.permissions, builtin: false })} /></Tooltip>
              {!r.builtin && <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => del(r)} />}
            </span>
          ) },
        ]} />
      {edit && <RoleEditor role={edit} groups={data.groups} onClose={() => setEdit(null)} onSaved={() => { reload(); notify.success('Role saved'); }} />}
    </div>
  );
}
