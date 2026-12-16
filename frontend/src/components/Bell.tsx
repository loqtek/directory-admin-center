import React, { useEffect, useState } from 'react';
import { Badge, Button, CounterBadge, Popover, PopoverSurface, PopoverTrigger, Text, tokens } from '@fluentui/react-components';
import { AlertRegular, CheckmarkCircleRegular, DismissRegular, ErrorCircleRegular, InfoRegular, WarningRegular } from '@fluentui/react-icons';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../App.tsx';
import { api } from '../api.ts';
import { fmtTs } from '../util.ts';

interface Notification {
  id: number;
  kind: 'condition' | 'event';
  severity: 'error' | 'warning' | 'info';
  title: string;
  detail: string;
  link: string;
  ts: number;
  last_ts: number;
  resolved: number | null;
  unread: boolean;
  emailed: boolean;
}

interface Listing { items: Notification[]; unread: number; open: number }

const ICON = {
  error: <ErrorCircleRegular style={{ color: tokens.colorPaletteRedForeground1 }} />,
  warning: <WarningRegular style={{ color: tokens.colorPaletteDarkOrangeForeground1 }} />,
  info: <InfoRegular style={{ color: tokens.colorBrandForeground1 }} />,
};

/** The notifications bell in the header: what the console noticed by itself (services, AD, custom alerts). */
export default function Bell({ className }: { className?: string }) {
  const { me } = useAuth();
  const nav = useNavigate();
  const [data, setData] = useState<Listing>({ items: [], unread: 0, open: 0 });
  const [open, setOpen] = useState(false);
  const load = () => api.get<Listing>('/api/notifications', undefined, { background: true }).then(setData).catch(() => { /* the next round tries again */ });
  useEffect(() => { load(); const t = setInterval(load, 30000); return () => clearInterval(t); }, []);
  const toggle = (on: boolean) => {
    setOpen(on);
    if (on) load();
    // what was new stays marked while the list is open, and is read once it closes
    else if (data.unread) api.post('/api/notifications/seen').then(load).catch(() => { /* stays unread */ });
  };
  const dismiss = async (id?: number) => {
    setData((d) => { const items = id ? d.items.filter((x) => x.id !== id) : []; return { items, unread: items.filter((x) => x.unread).length, open: 0 }; });
    try { await api.post('/api/notifications/dismiss', { id: id ?? null }); } finally { load(); }
  };
  const go = (to: string) => { toggle(false); nav(to); };
  const admin = (me.permissions || []).includes('settings.manage');
  return (
    <Popover open={open} onOpenChange={(_, d) => toggle(d.open)} positioning="below-end" trapFocus>
      <PopoverTrigger disableButtonEnhancement>
        <Button appearance="transparent" className={className} style={{ position: 'relative', flexShrink: 0 }} aria-label={`Notifications${data.unread ? `, ${data.unread} new` : ''}`}
          icon={<AlertRegular />}>
          {data.unread > 0 && <CounterBadge count={data.unread} size="small" color="danger" style={{ position: 'absolute', top: 2, right: 2 }} />}
        </Button>
      </PopoverTrigger>
      <PopoverSurface style={{ padding: 0, width: 'min(420px, calc(100vw - 24px))' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '10px 8px 10px 16px', borderBottom: `1px solid ${tokens.colorNeutralStroke2}` }}>
          <Text weight="semibold" style={{ flex: 1 }}>Notifications</Text>
          {data.items.length > 0 && <Button size="small" appearance="subtle" onClick={() => dismiss()}>Clear all</Button>}
          {admin && <Button size="small" appearance="subtle" onClick={() => go('/settings/alerts')}>Settings</Button>}
        </div>
        <div style={{ maxHeight: 'min(480px, 70vh)', overflowY: 'auto' }}>
          {data.items.length === 0 && (
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', padding: 16 }}><CheckmarkCircleRegular style={{ color: tokens.colorPaletteGreenForeground1 }} /><Text>Nothing to report</Text></div>
          )}
          {data.items.map((n) => (
            <div key={n.id} style={{ display: 'flex', gap: 10, padding: '10px 8px 10px 16px', borderBottom: `1px solid ${tokens.colorNeutralStroke3}`, background: n.unread ? tokens.colorNeutralBackground1Selected : undefined, opacity: n.resolved ? 0.75 : 1 }}>
              <span style={{ fontSize: 18, lineHeight: '20px' }}>{n.resolved ? <CheckmarkCircleRegular style={{ color: tokens.colorPaletteGreenForeground1 }} /> : ICON[n.severity]}</span>
              <div role={n.link ? 'button' : undefined} tabIndex={n.link ? 0 : undefined} style={{ flex: 1, minWidth: 0, cursor: n.link ? 'pointer' : undefined }}
                onClick={() => n.link && go(n.link)} onKeyDown={(e) => { if (n.link && e.key === 'Enter') go(n.link); }}>
                <Text block weight={n.unread ? 'semibold' : 'regular'} style={{ overflowWrap: 'anywhere' }}>{n.title}</Text>
                {n.detail && <Text block size={200} style={{ whiteSpace: 'pre-line', overflowWrap: 'anywhere', color: tokens.colorNeutralForeground2 }}>{n.detail}</Text>}
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap', marginTop: 2 }}>
                  <Text size={100} style={{ color: tokens.colorNeutralForeground3 }}>{fmtTs(n.kind === 'event' ? n.last_ts : n.ts)}</Text>
                  {!!n.resolved && <Badge size="small" appearance="tint" color="success">Resolved {fmtTs(n.resolved)}</Badge>}
                  {n.emailed && <Badge size="small" appearance="outline">Emailed</Badge>}
                </div>
              </div>
              <Button size="small" appearance="subtle" icon={<DismissRegular />} aria-label={`Dismiss: ${n.title}`} onClick={() => dismiss(n.id)} />
            </div>
          ))}
        </div>
      </PopoverSurface>
    </Popover>
  );
}
