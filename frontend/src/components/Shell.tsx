import React, { useEffect, useState } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  Avatar, Button, Dropdown, Menu, MenuDivider, MenuGroup, MenuGroupHeader, MenuItem, MenuItemRadio, MenuList,
  MenuPopover, MenuTrigger, Option, Text, Tooltip, makeStyles, tokens, Input, Badge,
} from '@fluentui/react-components';
import {
  HomeRegular, PersonRegular, PeopleRegular, DesktopRegular, FolderRegular, DatabaseRegular,
  FlashRegular, BuildingRegular, GlobeRegular, DocumentRegular, ServerRegular, HistoryRegular,
  SettingsRegular, NavigationRegular, SignOutRegular, SearchRegular, ChevronDownRegular, ChevronRightRegular,
  PulseRegular, CertificateRegular, CloudRegular, MailRegular, PeopleTeamRegular, PhoneLaptopRegular, GridDotsRegular, WeatherMoonRegular, ArrowRepeatAllRegular,
} from '@fluentui/react-icons';
import { useAuth } from '../App.tsx';
import { api } from '../api.ts';
import Bell from './Bell.tsx';
import { TwoStepDialog } from './TwoStep.tsx';
import { setUpnSuffixCache, useUi } from './common.tsx';
import { EditQuickActions, useQuickActions } from './QuickActions.tsx';
import type { DcConfig, DirObject, ThemeMode } from '../types.ts';

const useStyles = makeStyles({
  root: { display: 'grid', gridTemplateRows: '48px 1fr', height: '100vh', background: tokens.colorNeutralBackground2 },
  header: {
    display: 'flex', alignItems: 'center', gap: '8px', padding: '0 12px 0 4px', minWidth: 0, overflow: 'hidden',
    background: tokens.colorBrandBackground, color: tokens.colorNeutralForegroundOnBrand,
  },
  appName: { fontWeight: 600, fontSize: '16px', marginLeft: '4px', whiteSpace: 'nowrap', color: tokens.colorNeutralForegroundOnBrand, textDecoration: 'none' },
  headerBtn: { color: tokens.colorNeutralForegroundOnBrand, minWidth: '40px', ':hover': { background: tokens.colorBrandBackgroundHover, color: tokens.colorNeutralForegroundOnBrand } },
  search: { flex: '0 1 460px', margin: '0 auto', minWidth: 0 },
  body: { display: 'grid', gridTemplateColumns: 'auto 1fr', minHeight: 0 },
  nav: {
    background: tokens.colorNeutralBackground3, overflowY: 'auto', borderRight: `1px solid ${tokens.colorNeutralStroke2}`,
    display: 'flex', flexDirection: 'column', paddingBottom: '16px',
  },
  navItem: {
    display: 'flex', alignItems: 'center', gap: '12px', height: '36px', padding: '0 16px', color: tokens.colorNeutralForeground1,
    textDecoration: 'none', fontSize: '14px', whiteSpace: 'nowrap', borderLeft: '3px solid transparent', cursor: 'pointer', userSelect: 'none',
    ':hover': { background: tokens.colorNeutralBackground3Hover },
  },
  active: { background: tokens.colorNeutralBackground1, borderLeft: `3px solid ${tokens.colorBrandStroke1}`, fontWeight: 600 },
  sub: { paddingLeft: '48px' },
  icon: { fontSize: '20px', display: 'flex', flexShrink: 0 },
  main: { overflow: 'auto', background: tokens.colorNeutralBackground1, minWidth: 0 },
});

interface NavLeaf {
  to: string;
  label: string;
  icon?: React.ReactElement;
  end?: boolean;
}

interface NavBranch {
  label: string;
  icon: React.ReactElement;
  children: NavLeaf[];
}

type NavEntry = NavLeaf | NavBranch;

const NAV: NavEntry[] = [
  { to: '/', label: 'Home', icon: <HomeRegular />, end: true },
  { to: '/live', label: 'Live activity', icon: <PulseRegular /> },
  { to: '/certificates', label: 'Certificates', icon: <CertificateRegular /> },
  {
    label: 'Users', icon: <PersonRegular />, children: [
      { to: '/users', label: 'Active users' },
      { to: '/contacts', label: 'Contacts' },
      { to: '/recycle-bin', label: 'Deleted objects' },
    ],
  },
  { to: '/groups', label: 'Groups', icon: <PeopleRegular /> },
  { to: '/computers', label: 'Computers', icon: <DesktopRegular /> },
  { to: '/ous', label: 'Organizational units', icon: <FolderRegular /> },
  {
    label: 'Macros', icon: <FlashRegular />, children: [
      { to: '/macros/custom', label: 'Custom macros' },
      { to: '/macros/onboard', label: 'Onboard a user' },
      { to: '/macros/offboard', label: 'Offboard a user' },
      { to: '/macros/groups', label: 'Group membership' },
      { to: '/macros/stale', label: 'Stale accounts' },
      { to: '/macros/software', label: 'Deploy software' },
      { to: '/macros/drives', label: 'Map drives & printers' },
      { to: '/macros/localadmin', label: 'Local admin rights' },
      { to: '/macros/manage', label: 'Manage macros' },
    ],
  },
  {
    label: 'Group Policy', icon: <DocumentRegular />, children: [
      { to: '/gpo', label: 'Group Policy objects', end: true },
      { to: '/gpo/sysvol', label: 'SYSVOL consistency' },
    ],
  },
  {
    label: 'Domain', icon: <BuildingRegular />, children: [
      { to: '/domain/overview', label: 'Overview & FSMO' },
      { to: '/domain/roles', label: 'Role migration' },
      { to: '/domain/password-policy', label: 'Password policies' },
      { to: '/domain/sites', label: 'Sites & subnets' },
      { to: '/domain/trusts', label: 'Trusts' },
    ],
  },
  { to: '/microsoft', label: 'Microsoft 365', icon: <CloudRegular /> }, // these three are only shown when connected
  { to: '/google', label: 'Google Workspace', icon: <PeopleTeamRegular /> },
  { to: '/mail', label: 'Mail server', icon: <MailRegular /> },
  { to: '/dns', label: 'DNS', icon: <GlobeRegular /> },
  { to: '/dcs', label: 'Domain controllers', icon: <ServerRegular /> },
  {
    label: 'Replication', icon: <ArrowRepeatAllRegular />, children: [
      { to: '/replication/status', label: 'Status' },
      { to: '/replication/topology', label: 'Topology & settings' },
      { to: '/replication/logs', label: 'Logs' },
      { to: '/replication/sysvol', label: 'SYSVOL replication' },
      { to: '/replication/add-dc', label: 'Add a domain controller' },
    ],
  },
  {
    label: 'Backup & restore', icon: <HistoryRegular />, children: [
      { to: '/backup/snapshots', label: 'Snapshots' },
      { to: '/backup/dc', label: 'DC backups' },
    ],
  },
  { to: '/explorer', label: 'Directory explorer', icon: <DatabaseRegular /> },
  { to: '/audit', label: 'Audit log', icon: <HistoryRegular /> },
  { to: '/settings', label: 'Settings', icon: <SettingsRegular /> },
];

const NEEDS: Record<string, string> = { '/microsoft': 'microsoft', '/google': 'google', '/mail': 'stalwart' };

function NavGroup({ item, collapsed, s }: { item: NavBranch; collapsed: boolean; s: ReturnType<typeof useStyles> }) {
  const loc = useLocation();
  const active = item.children.some((c) => loc.pathname.startsWith(c.to));
  const [open, setOpen] = useState(active);
  useEffect(() => { if (active) setOpen(true); }, [active]);
  return (
    <>
      <Tooltip content={item.label} relationship="label" positioning="after" visible={collapsed ? undefined : false}>
        <div className={s.navItem} onClick={() => setOpen(!open)} role="button" tabIndex={0}>
          <span className={s.icon}>{item.icon}</span>
          {!collapsed && <><span style={{ flex: 1 }}>{item.label}</span>{open ? <ChevronDownRegular /> : <ChevronRightRegular />}</>}
        </div>
      </Tooltip>
      {open && !collapsed && item.children.map((c) => (
        <NavLink key={c.to} to={c.to} end={c.end} className={({ isActive }) => `${s.navItem} ${s.sub} ${isActive ? s.active : ''}`}>{c.label}</NavLink>
      ))}
    </>
  );
}

const PAGE_OF_KIND: Record<string, string> = { user: '/users', group: '/groups', computer: '/computers', contact: '/contacts', ou: '/ous' };

function GlobalSearch() {
  const nav = useNavigate();
  const [q, setQ] = useState('');
  const [results, setResults] = useState<DirObject[]>([]);
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (q.length < 2) { setResults([]); return undefined; }
    const t = setTimeout(() => api.get<DirObject[]>('/api/dir/resolve', { q, types: 'user,group,computer,contact,ou', limit: 12 }).then(setResults).catch(() => {}), 250);
    return () => clearTimeout(t);
  }, [q]);
  const go = (r: DirObject) => {
    const page = PAGE_OF_KIND[r.kind] || '/explorer';
    nav(`${page}?open=${encodeURIComponent(r.dn)}`);
    setQ(''); setOpen(false);
  };
  return (
    <div style={{ position: 'relative', width: '100%' }}>
      <Input contentBefore={<SearchRegular />} placeholder="Search users, groups, computers…" value={q} style={{ width: '100%' }}
        onChange={(e) => { setQ(e.target.value); setOpen(true); }} onBlur={() => setTimeout(() => setOpen(false), 200)}
        onKeyDown={(e) => { if (e.key === 'Enter' && results[0]) go(results[0]); }} />
      {open && results.length > 0 && (
        <div style={{ position: 'absolute', top: 36, left: 0, right: 0, background: tokens.colorNeutralBackground1, boxShadow: tokens.shadow16, borderRadius: 4, zIndex: 1000, maxHeight: 400, overflowY: 'auto' }}>
          {results.map((r) => (
            <div key={r.dn} onMouseDown={() => go(r)} style={{ padding: '8px 12px', cursor: 'pointer', color: tokens.colorNeutralForeground1, display: 'flex', gap: 8 }}>
              <Badge appearance="outline" size="small">{r.kind}</Badge>
              <span>{r.displayName || r.name}</span>
              <span style={{ color: tokens.colorNeutralForeground3, fontSize: 12 }}>{r.sAMAccountName}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function DcSwitcher() {
  const { me, refresh } = useAuth();
  const { notify } = useUi();
  const [dcs, setDcs] = useState<DcConfig[]>([]);
  useEffect(() => { api.get<DcConfig[]>('/api/settings/dcs').then(setDcs).catch(() => {}); }, []);
  if (dcs.length < 2) return null;
  return (
    <Dropdown size="small" value={me.dc ? `DC: ${me.dc.name}` : 'DC'} selectedOptions={[String(me.dc?.id)]} style={{ minWidth: 150 }}
      onOptionSelect={async (_, d) => {
        try { await api.post('/api/auth/dc', { dc_id: Number(d.optionValue) }); setUpnSuffixCache(null); await refresh(); notify.success('Switched domain controller'); } catch (e) { notify.error(e); }
      }}>
      {dcs.filter((d) => d.enabled !== false).map((d) => <Option key={d.id} value={String(d.id)} text={d.name}>{d.name} <span style={{ opacity: 0.6, fontSize: 12 }}>({d.domain || d.host})</span></Option>)}
    </Dropdown>
  );
}

export default function Shell({ children }: { children: React.ReactNode }) {
  const s = useStyles();
  const { me, logout, theme } = useAuth();
  const [collapsed, setCollapsed] = useState(() => window.innerWidth < 900);
  const nav = useNavigate();
  const quick = useQuickActions();
  const [twoStep, setTwoStep] = useState(false);
  return (
    <div className={s.root}>
      <header className={s.header}>
        <Button appearance="transparent" className={s.headerBtn} icon={<GridDotsRegular />} aria-label="App launcher" onClick={() => nav('/')} />
        <NavLink to="/" className={s.appName}>Directory Admin Center</NavLink>
        <div className={s.search}><GlobalSearch /></div>
        <DcSwitcher />
        <Bell className={s.headerBtn} />
        <Menu>
          <MenuTrigger>
            <Button appearance="transparent" className={s.headerBtn} aria-label="Account">
              <Avatar name={me.display_name} size={32} color="colorful" />
            </Button>
          </MenuTrigger>
          <MenuPopover>
            <div style={{ padding: '12px 16px', maxWidth: 320 }}>
              <Text weight="semibold" block>{me.display_name}</Text>
              <Text size={200} block>{me.kind === 'ad' ? me.upn : me.kind === 'oidc' ? `Single sign-on · ${me.upn || me.username} (${me.role_name || me.role})` : `Local account (${me.role_name || me.role})`}</Text>
              {me.dc && <Text size={200} block style={{ color: tokens.colorNeutralForeground3 }}>Connected to {me.dc.name} · {me.dc.domain}</Text>}
              {me.kind !== 'ad' && <Text size={200} block style={{ color: tokens.colorNeutralForeground3 }}>{me.service_account ? 'Directory changes run as the service account' : 'No service account configured'}</Text>}
            </div>
            <MenuList checkedValues={{ theme: [theme.mode] }} onCheckedValueChange={(_, d) => theme.setMode(d.checkedItems[0] as ThemeMode)}>
              <MenuDivider />
              <MenuGroup>
                <MenuGroupHeader><WeatherMoonRegular /> Theme</MenuGroupHeader>
                <MenuItemRadio name="theme" value="system">System</MenuItemRadio>
                <MenuItemRadio name="theme" value="light">Light</MenuItemRadio>
                <MenuItemRadio name="theme" value="dark">Dark</MenuItemRadio>
              </MenuGroup>
              <MenuDivider />
              {me.kind !== 'oidc' && <MenuItem icon={<PhoneLaptopRegular />} onClick={() => setTwoStep(true)}>Two-step sign-in{me.totp ? ' (on)' : '…'}</MenuItem>}
              <MenuItem icon={<SignOutRegular />} onClick={logout}>Sign out</MenuItem>
            </MenuList>
          </MenuPopover>
        </Menu>
        {twoStep && <TwoStepDialog onClose={() => setTwoStep(false)} />}
      </header>
      <div className={s.body}>
        <nav className={s.nav} style={{ width: collapsed ? 52 : 248 }}>
          <div className={s.navItem} onClick={() => setCollapsed(!collapsed)} role="button" aria-label="Toggle navigation">
            <span className={s.icon}><NavigationRegular /></span>
          </div>
          {NAV.filter((item) => !('to' in item) || !NEEDS[item.to] || (me.linked || []).includes(NEEDS[item.to])).map((item) => ('children' in item ? <NavGroup key={item.label} item={item} collapsed={collapsed} s={s} /> : (
            <Tooltip key={item.to} content={item.label} relationship="label" positioning="after" visible={collapsed ? undefined : false}>
              <NavLink to={item.to} end={item.end} className={({ isActive }) => `${s.navItem} ${isActive ? s.active : ''}`}>
                <span className={s.icon}>{item.icon}</span>{!collapsed && item.label}
              </NavLink>
            </Tooltip>
          )))}
          {!collapsed && (
            <div style={{ marginTop: 16, padding: '0 16px', display: 'flex', flexDirection: 'column', gap: 6 }}>
              <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', justifyContent: 'space-between' }}>
                <Text size={200} weight="semibold" style={{ color: tokens.colorNeutralForeground3 }}>QUICK ACTIONS</Text>
                <EditQuickActions />
              </div>
              {quick.map((x) => (
                <Button key={x.key} size="small" icon={x.icon} title={x.title || x.label} onClick={() => nav(x.to)} style={{ justifyContent: 'flex-start', minWidth: 0 }}>
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{x.label}</span>
                </Button>
              ))}
            </div>
          )}
        </nav>
        <main className={s.main}>{children}</main>
      </div>
    </div>
  );
}
