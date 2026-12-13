import React, { useEffect, useState } from 'react';
import { Badge, Button, Dropdown, Input, Option, Text } from '@fluentui/react-components';
import { AddRegular, ArrowSyncRegular, DeleteRegular, SearchRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Info, Page, SelectField, SimpleDialog, TextField, useAsync, useUi } from '../components/common.tsx';
import { useAuth } from '../App.tsx';

const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'PTR', 'NS'];
const HINTS: Record<string, string> = { A: '10.0.0.10', AAAA: 'fd00::10', CNAME: 'host.example.com', MX: '10 mail.example.com', TXT: 'v=spf1 -all', SRV: '0 100 389 dc1.example.com (priority weight port target)', PTR: 'host.example.com', NS: 'dc2.example.com' };

interface Zone {
  dn: string;
  name: string;
  partition: string;
  reverse?: boolean;
}

interface DnsRecord {
  name: string;
  type: string;
  value: string;
  ttl?: number;
  static?: boolean;
}

export default function Dns() {
  const { me } = useAuth();
  const zones = useAsync(() => api.get<Zone[]>('/api/domain/dns/zones'), []);
  const [zone, setZone] = useState<Zone | null>(null);
  const records = useAsync<DnsRecord[]>(() => (zone ? api.get<DnsRecord[]>('/api/domain/dns/records', { zone_dn: zone.dn }) : []), [zone?.dn]);
  const [q, setQ] = useState('');
  const [sel, setSel] = useState(new Set<string>());
  const [add, setAdd] = useState<{ name: string; type: string; data: string } | null>(null);
  const [newZone, setNewZone] = useState<string | null>(null);
  const { notify, confirm } = useUi();
  useEffect(() => { if (zones.data?.length && !zone) setZone(zones.data.find((z) => !z.reverse && !z.name.startsWith('_msdcs')) || zones.data[0]); }, [zones.data, zone]);
  const sshOn = me.dc?.ssh?.enabled;
  const rows = (records.data || []).map((r, i) => ({ ...r, key: `${r.name}|${r.type}|${r.value}|${i}` }))
    .filter((r) => !q || `${r.name} ${r.value}`.toLowerCase().includes(q.toLowerCase()));

  const addRecord = async () => {
    if (!zone) return;
    try { await api.post('/api/dcs/dns/record', { zone: zone.name, ...add }); notify.success('Record added'); setAdd(null); records.reload(); } catch (e) { notify.error(e); }
  };
  const del = async () => {
    if (!zone) return;
    const list = rows.filter((r) => sel.has(r.key));
    if (!(await confirm({ title: 'Delete DNS records', message: `Delete ${list.length} record(s)?`, danger: true }))) return;
    for (const r of list) {
      let data = r.value;
      if (r.type === 'TXT') data = data.replace(/^"|"$/g, '');
      else data = data.split(' ').map((p) => p.replace(/\.$/, '')).join(' ');
      try { await api.post('/api/dcs/dns/record/delete', { zone: zone.name, name: r.name, type: r.type, data }); } catch (e) { notify.error(e); }
    }
    setSel(new Set()); records.reload();
  };
  const createZone = async () => {
    try { await api.post('/api/dcs/dns/zone', { zone: newZone }); notify.success('Zone created'); setNewZone(null); zones.reload(); } catch (e) { notify.error(e); }
  };
  const deleteZone = async () => {
    if (!zone) return;
    if (!(await confirm({ title: 'Delete zone', message: `Delete the zone ${zone.name} and all its records?`, danger: true }))) return;
    try { await api.post('/api/dcs/dns/zone/delete', { zone: zone.name }); setZone(null); zones.reload(); } catch (e) { notify.error(e); }
  };

  return (
    <Page title="DNS" description="AD-integrated DNS zones and records."
      commands={[
        { label: 'Add record', icon: <AddRegular />, disabled: !zone || !sshOn, onClick: () => setAdd({ name: '', type: 'A', data: '' }) },
        { label: 'Delete', icon: <DeleteRegular />, disabled: !sel.size || !sshOn, onClick: del },
        { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: () => { zones.reload(); records.reload(); } },
        '-',
        { label: 'New zone', icon: <AddRegular />, disabled: !sshOn, onClick: () => setNewZone('') },
        { label: 'Delete zone', icon: <DeleteRegular />, disabled: !zone || !sshOn, onClick: deleteZone },
      ]}>
      {!sshOn && <Info intent="warning">Records are read over LDAP. To add or delete records, enable SSH for the connected DC ({me.dc?.name}) in Settings &gt; Domain controllers.</Info>}
      <ErrorBar error={zones.error || records.error} />
      <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
        <Dropdown style={{ minWidth: 320 }} value={zone ? `${zone.name} (${zone.partition})` : ''} selectedOptions={zone ? [zone.dn] : []}
          onOptionSelect={(_, d) => { setZone((zones.data || []).find((z) => z.dn === d.optionValue) || null); setSel(new Set()); }}>
          {(zones.data || []).map((z) => <Option key={z.dn} value={z.dn} text={z.name}>{z.name} <Badge appearance="outline" size="small" style={{ marginLeft: 6 }}>{z.partition}</Badge></Option>)}
        </Dropdown>
        <Input contentBefore={<SearchRegular />} placeholder="Filter records" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      <DataTable rows={rows} getKey={(r) => r.key} loading={records.loading} selection={sel} onSelectionChange={setSel} pageSize={500}
        columns={[
          { key: 'name', label: 'Name' }, { key: 'type', label: 'Type', width: 80 }, { key: 'value', label: 'Data', render: (r) => <span style={{ fontFamily: 'monospace', fontSize: 12 }}>{r.value}</span> },
          { key: 'ttl', label: 'TTL', width: 80 }, { key: 'static', label: 'Static', render: (r) => (r.static ? 'Yes' : 'Dynamic'), width: 80 },
        ]} />
      {add && zone && (
        <SimpleDialog open title={`Add record to ${zone.name}`} onClose={() => setAdd(null)} actions={<><Button appearance="primary" disabled={!add.name || !add.data} onClick={addRecord}>Add</Button><Button onClick={() => setAdd(null)}>Cancel</Button></>}>
          <TextField label="Name" value={add.name} onChange={(v) => setAdd({ ...add, name: v })} hint="Relative to the zone; @ for the zone itself" />
          <SelectField label="Type" value={add.type} onChange={(v) => setAdd({ ...add, type: v })} options={TYPES.map((t) => ({ value: t, label: t }))} />
          <TextField label="Data" value={add.data} onChange={(v) => setAdd({ ...add, data: v })} placeholder={HINTS[add.type]} />
          <Text size={200}>Changes are made on {me.dc?.name} via SSH and replicate to the other DCs.</Text>
        </SimpleDialog>
      )}
      {newZone !== null && (
        <SimpleDialog open title="New primary zone" onClose={() => setNewZone(null)} actions={<><Button appearance="primary" disabled={!newZone} onClick={createZone}>Create</Button><Button onClick={() => setNewZone(null)}>Cancel</Button></>}>
          <TextField label="Zone name" value={newZone} onChange={setNewZone} hint="e.g. branch.example.com or 10.in-addr.arpa" />
        </SimpleDialog>
      )}
    </Page>
  );
}
