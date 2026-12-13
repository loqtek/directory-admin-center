import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Badge, Button, Card, CardHeader, Text, makeStyles, tokens } from '@fluentui/react-components';
import {
  PeopleRegular, ServerRegular, BuildingRegular, HistoryRegular,
  PersonRegular, DesktopRegular, LockClosedRegular, ProhibitedRegular, FolderRegular, } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { ErrText, ErrorBar, KeyValues, Loading, Page, useAsync } from '../components/common.tsx';
import { useAuth } from '../App.tsx';
import { EditQuickActions, useQuickActions } from '../components/QuickActions.tsx';
import { fmtTs } from '../util.ts';

const useStyles = makeStyles({
  grid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(340px, 1fr))', gap: '16px' },
  tiles: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(150px, 1fr))', gap: '12px' },
  tile: { padding: '16px', cursor: 'pointer', ':hover': { boxShadow: tokens.shadow8 } },
  num: { fontSize: '28px', fontWeight: 600, lineHeight: '36px' },
});

function Tile({ icon, label, value, onClick, color }: {
  icon: React.ReactElement; label: string; value: React.ReactNode; onClick: () => void; color?: string;
}) {
  const s = useStyles();
  return (
    <Card className={s.tile} onClick={onClick}>
      <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8, color: color || tokens.colorBrandForeground1, fontSize: 20 }}>{icon}<Text size={300} style={{ color: tokens.colorNeutralForeground2 }}>{label}</Text></div>
      <div className={s.num}>{value ?? '—'}</div>
    </Card>
  );
}

export default function Home() {
  const s = useStyles();
  const nav = useNavigate();
  const { me } = useAuth();
  const quick = useQuickActions();
  const info = useAsync(() => api.get('/api/domain/info'), []);
  const health = useAsync(() => api.get('/api/dcs/health'), []);
  const audit = useAsync(() => api.get('/api/settings/audit', { limit: 8 }), []);
  const d = info.data;
  return (
    <Page title={`Welcome, ${me.display_name.split(' ')[0]}`} description={d ? `${d.domain} (${d.netbios}) · connected to ${d.connected_dc}` : ''}>
      <ErrorBar error={info.error} />
      {info.loading && <Loading />}
      {d && (
        <div className={s.tiles}>
          <Tile icon={<PersonRegular />} label="Users" value={d.counts.users} onClick={() => nav('/users')} />
          <Tile icon={<ProhibitedRegular />} label="Disabled users" value={d.counts.disabled_users} color={tokens.colorPaletteMarigoldForeground1} onClick={() => nav('/users')} />
          <Tile icon={<LockClosedRegular />} label="Locked out" value={d.counts.locked_users} color={tokens.colorPaletteRedForeground1} onClick={() => nav('/users')} />
          <Tile icon={<PeopleRegular />} label="Groups" value={d.counts.groups} onClick={() => nav('/groups')} />
          <Tile icon={<DesktopRegular />} label="Computers" value={d.counts.computers} onClick={() => nav('/computers')} />
          <Tile icon={<FolderRegular />} label="OUs" value={d.counts.ous} onClick={() => nav('/ous')} />
        </div>
      )}
      <div className={s.grid}>
        <Card>
          <CardHeader header={<Text weight="semibold">Quick actions</Text>} action={<EditQuickActions />} />
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, alignItems: 'flex-start' }}>
            {quick.map((x) => <Button key={x.key} appearance="subtle" icon={x.icon} title={x.title} onClick={() => nav(x.to)}>{x.label}</Button>)}
          </div>
        </Card>
        <Card>
          <CardHeader header={<Text weight="semibold">Domain controllers</Text>} action={<Button size="small" appearance="transparent" onClick={() => nav('/dcs')}>View all</Button>} />
          {health.loading ? <Loading /> : (health.data || []).map((dc: { id: number; name: string; host: string; ok: boolean; latency_ms: number; error?: string }) => (
            <div key={dc.id} style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8, padding: '4px 0' }}>
              <ServerRegular />
              <Text style={{ flex: 1 }}>{dc.name} <span style={{ color: tokens.colorNeutralForeground3, fontSize: 12 }}>{dc.host}</span></Text>
              {dc.ok ? <Badge appearance="tint" color="success">Online · {dc.latency_ms} ms</Badge> : <ErrText style={{ flex: 1 }}>{dc.error || 'Offline'}</ErrText>}
            </div>
          ))}
        </Card>
        {d && (
          <Card>
            <CardHeader header={<Text weight="semibold">Domain</Text>} action={<Button size="small" appearance="transparent" icon={<BuildingRegular />} onClick={() => nav('/domain/overview')}>Details</Button>} />
            <KeyValues items={[
              ['Forest', d.forest], ['Domain functional level', d.domain_level], ['Forest functional level', d.forest_level],
              ['PDC emulator', d.fsmo.pdc.server], ['Recycle Bin', d.recycle_bin ? 'Enabled' : 'Disabled'],
            ]} />
          </Card>
        )}
        <Card>
          <CardHeader header={<Text weight="semibold">Recent activity</Text>} action={<Button size="small" appearance="transparent" icon={<HistoryRegular />} onClick={() => nav('/audit')}>Audit log</Button>} />
          {(audit.data || []).map((a: { id: number; action: string; actor: string; target: string; success: boolean; ts: number }) => (
            <div key={a.id} style={{ display: 'flex', gap: 8, padding: '3px 0', fontSize: 13 }}>
              <Badge appearance="tint" color={a.success ? 'brand' : 'danger'} size="small">{a.action}</Badge>
              <Text size={200} style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{a.actor} → {a.target}</Text>
              <Text size={200} style={{ color: tokens.colorNeutralForeground3 }}>{fmtTs(a.ts)}</Text>
            </div>
          ))}
        </Card>
      </div>
    </Page>
  );
}
