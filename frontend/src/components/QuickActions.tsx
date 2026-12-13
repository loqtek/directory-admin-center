import React, { useEffect, useState } from 'react';
import { Button, Checkbox, Spinner, Text, Tooltip, tokens } from '@fluentui/react-components';
import {
  ArrowRepeatAllRegular, BoxRegular, CertificateRegular, ClockRegular, EditRegular, FlashRegular, HardDriveRegular, KeyRegular, PeopleRegular,
  PeopleAddRegular, PersonAddRegular, PersonDeleteRegular, ShieldPersonRegular,
} from '@fluentui/react-icons';
import { useAuth } from '../App.tsx';
import { api } from '../api.ts';
import { SimpleDialog, useUi } from './common.tsx';

const EVENT = 'adac-quick-changed';

/** Call after saving or deleting a macro, so the quick actions follow. */
export const macrosChanged = () => window.dispatchEvent(new Event(EVENT));

// Everything that isn't a macro but can be a quick action. Ids are stored on the server (macros.py: QUICK_DEFAULT).
export interface QuickAction {
  key: string;
  label: string;
  to: string;
  icon: React.ReactElement;
  title?: string;
}

interface MacroSummary {
  id: number;
  name: string;
  type: string;
  description?: string;
  quick?: boolean;
}

const BUILTIN: { id: string; label: string; to: string; icon: React.ReactElement }[] = [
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
const MACRO: Record<string, { icon: React.ReactElement; to: (id: number) => string }> = {
  custom: { icon: <FlashRegular />, to: (id: number) => `/macros/custom?run=${id}` },
  onboard: { icon: <PersonAddRegular />, to: (id: number) => `/macros/onboard?macro=${id}` },
  offboard: { icon: <PersonDeleteRegular />, to: (id: number) => `/macros/offboard?macro=${id}` },
};
const byName = (a: { label: string }, b: { label: string }) => a.label.localeCompare(b.label, undefined, { sensitivity: 'base', numeric: true });

/** The quick actions, in alphabetical order. The same list is shown in the menu and on Home. */
export function useQuickActions(): QuickAction[] {
  const { me } = useAuth();
  const mayRun = (me.permissions || []).includes('macros.run');
  const [state, setState] = useState<{ builtin: string[]; macros: MacroSummary[] }>({ builtin: [], macros: [] });
  useEffect(() => {
    let stop = false;
    const load = () => Promise.all([api.get<{ builtin: string[] }>('/api/macros/quick'), api.get<MacroSummary[]>('/api/macros')])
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

interface EditState {
  builtin: Set<string>;
  list: MacroSummary[];
  macros: Set<number>;
}

function EditDialog({ onClose }: { onClose: () => void }) {
  const [v, setV] = useState<EditState | null>(null);
  const [busy, setBusy] = useState(false);
  const { notify } = useUi();
  useEffect(() => {
    Promise.all([api.get<{ builtin: string[] }>('/api/macros/quick'), api.get<MacroSummary[]>('/api/macros')]).then(([q, list]) => setV({
      builtin: new Set(q.builtin), list: list.filter((m) => MACRO[m.type]), macros: new Set(list.filter((m) => m.quick).map((m) => m.id)),
    })).catch((e) => { notify.error(e); onClose(); });
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const toggleBuiltin = (id: string) => setV((p) => { if (!p) return p; const s = new Set(p.builtin); if (s.has(id)) s.delete(id); else s.add(id); return { ...p, builtin: s }; });
  const toggleMacro = (id: number) => setV((p) => { if (!p) return p; const s = new Set(p.macros); if (s.has(id)) s.delete(id); else s.add(id); return { ...p, macros: s }; });
  const save = async () => {
    setBusy(true);
    if (!v) return;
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
            {[...BUILTIN].sort(byName).map((b) => <Checkbox key={b.id} label={b.label} checked={v.builtin.has(b.id)} onChange={() => toggleBuiltin(b.id)} />)}
          </div>
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            <Text weight="semibold">Macros</Text>
            {v.list.length === 0 && <Text style={{ color: tokens.colorNeutralForeground3 }}>None yet</Text>}
            {v.list.map((m) => ({ ...m, label: m.name })).sort(byName).map((m) => <Checkbox key={m.id} label={m.name} checked={v.macros.has(m.id)} onChange={() => toggleMacro(m.id)} />)}
          </div>
        </div>
      )}
    </SimpleDialog>
  );
}

/** Pencil button, for people who may change macros. */
export function EditQuickActions({ size = 'small' }: { size?: 'small' | 'medium' | 'large' }) {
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
