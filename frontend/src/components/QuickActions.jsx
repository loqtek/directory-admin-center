import React, { useEffect, useState } from 'react';
import { Button, Checkbox, Spinner, Text, Tooltip, tokens } from '@fluentui/react-components';
import {
  ArrowRepeatAllRegular, BoxRegular, CertificateRegular, ClockRegular, EditRegular, FlashRegular, HardDriveRegular, KeyRegular, PeopleRegular,
  PeopleAddRegular, PersonAddRegular, PersonDeleteRegular, ShieldPersonRegular,
} from '@fluentui/react-icons';
import { useAuth } from '../App.jsx';
import { api } from '../api.js';
import { SimpleDialog, useUi } from './common.jsx';

const EVENT = 'adac-quick-changed';

/** Call after saving or deleting a macro, so the quick actions follow. */
export const macrosChanged = () => window.dispatchEvent(new Event(EVENT));

// Everything that isn't a macro but can be a quick action. Ids are stored on the server (macros.py: QUICK_DEFAULT).
const BUILTIN = [
  { id: 'onboard', label: 'Onboard a user', to: '/macros/onboard', icon: <PersonAddRegular /> },
  { id: 'offboard', label: 'Offboard a user', to: '/macros/offboard', icon: <PersonDeleteRegular /> },
  { id: 'password', label: 'Reset a password', to: '/users', icon: <KeyRegular /> },
  { id: 'groups', label: 'Manage groups', to: '/groups', icon: <PeopleRegular /> },
  { id: 'bulk', label: 'Group membership in bulk', to: '/macros/groups', icon: <PeopleAddRegular /> },
  { id: 'stale', label: 'Stale accounts', to: '/macros/stale', icon: <ClockRegular /> },
  { id: 'software', label: 'Deploy software', to: '/macros/software', icon: <BoxRegular /> },
  { id: 'drives', label: 'Map drives & printers', to: '/macros/drives', icon: <HardDriveRegular /> },
  { id: 'localadmin', label: 'Local admin rights', to: '/macros/localadmin', icon: <ShieldPersonRegular /> },
  { id: 'replication', label: 'Check replication', to: '/replication/status', icon: <ArrowRepeatAllRegular /> },
  { id: 'certificates', label: 'Certificates', to: '/certificates', icon: <CertificateRegular /> },
];
const MACRO = {
  custom: { icon: <FlashRegular />, to: (id) => `/macros/custom?run=${id}` },
  onboard: { icon: <PersonAddRegular />, to: (id) => `/macros/onboard?macro=${id}` },
  offboard: { icon: <PersonDeleteRegular />, to: (id) => `/macros/offboard?macro=${id}` },
};
const byName = (a, b) => a.label.localeCompare(b.label, undefined, { sensitivity: 'base', numeric: true });

/** The quick actions, in alphabetical order. The same list is shown in the menu and on Home. */
export function useQuickActions() {
  const { me } = useAuth();
  const mayRun = (me.permissions || []).includes('macros.run');
  const [state, setState] = useState({ builtin: [], macros: [] });
  useEffect(() => {
    let stop = false;
    const load = () => Promise.all([api.get('/api/macros/quick'), api.get('/api/macros')])
      .then(([q, list]) => { if (!stop) setState({ builtin: q.builtin, macros: list }); }).catch(() => {});
    load();
    window.addEventListener(EVENT, load);
    return () => { stop = true; window.removeEventListener(EVENT, load); };
  }, []);
  return [
    ...BUILTIN.filter((b) => state.builtin.includes(b.id)).map((b) => ({ ...b, key: b.id })),
    ...(mayRun ? state.macros.filter((m) => m.quick && MACRO[m.type]).map((m) => ({ key: `m${m.id}`, label: m.name, title: m.description, icon: MACRO[m.type].icon, to: MACRO[m.type].to(m.id) })) : []),
  ].sort(byName);
}

function EditDialog({ onClose }) {
  const [v, setV] = useState(null);
  const [busy, setBusy] = useState(false);
  const { notify } = useUi();
  useEffect(() => {
    Promise.all([api.get('/api/macros/quick'), api.get('/api/macros')]).then(([q, list]) => setV({
      builtin: new Set(q.builtin), list: list.filter((m) => MACRO[m.type]), macros: new Set(list.filter((m) => m.quick).map((m) => m.id)),
    })).catch((e) => { notify.error(e); onClose(); });
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const toggle = (k, id) => setV((p) => { const s = new Set(p[k]); if (s.has(id)) s.delete(id); else s.add(id); return { ...p, [k]: s }; });
  const save = async () => {
    setBusy(true);
    try { await api.put('/api/macros/quick', { builtin: [...v.builtin], macros: [...v.macros] }); macrosChanged(); onClose(); } catch (e) { notify.error(e); setBusy(false); }
  };
  return (
    <SimpleDialog open title="Edit quick actions" onClose={onClose}
      actions={<><Button appearance="primary" disabled={!v || busy} onClick={save}>Save</Button><Button onClick={onClose}>Cancel</Button></>}>
      <Text>Tick what should be in the list. It's the same for everyone who uses this console.</Text>
      {!v ? <Spinner size="small" /> : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 16 }}>
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            <Text weight="semibold">Pages</Text>
            {[...BUILTIN].sort(byName).map((b) => <Checkbox key={b.id} label={b.label} checked={v.builtin.has(b.id)} onChange={() => toggle('builtin', b.id)} />)}
          </div>
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            <Text weight="semibold">Macros</Text>
            {v.list.length === 0 && <Text style={{ color: tokens.colorNeutralForeground3 }}>None yet</Text>}
            {v.list.map((m) => ({ ...m, label: m.name })).sort(byName).map((m) => <Checkbox key={m.id} label={m.name} checked={v.macros.has(m.id)} onChange={() => toggle('macros', m.id)} />)}
          </div>
        </div>
      )}
    </SimpleDialog>
  );
}

/** Pencil button, for people who may change macros. */
export function EditQuickActions({ size = 'small' }) {
  const { me } = useAuth();
  const [open, setOpen] = useState(false);
  if (!(me.permissions || []).includes('macros.manage')) return null;
  return (
    <>
      <Tooltip content="Edit quick actions" relationship="label">
        <Button size={size} appearance="subtle" icon={<EditRegular />} onClick={() => setOpen(true)} />
      </Tooltip>
      {open && <EditDialog onClose={() => setOpen(false)} />}
    </>
  );
}
