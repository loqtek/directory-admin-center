import React, { useEffect, useState } from 'react';
import {
  Badge, Button, DrawerBody, DrawerHeader, DrawerHeaderTitle, Field, Input, OverlayDrawer, Switch, Tab, TabList, Text,
  Textarea, tokens, } from '@fluentui/react-components';
import {
  AddRegular, ArrowSyncRegular, DeleteRegular, DismissRegular, DocumentRegular, FolderRegular, SaveRegular,
  ArrowLeftRegular, LinkRegular, EditRegular,
} from '@fluentui/react-icons';
import { api } from '../api.ts';
import {
  CommandBar, DataTable, ErrorBar, KeyValues, Loading, Mono, OuPicker, Page, SelectField, SimpleDialog, TextField, errorText, useAsync, useUi,
} from '../components/common.tsx';
import { GpoLinksTab } from '../components/ObjectPanel.tsx';
import { fmtDate, ouPath } from '../util.ts';

const REG_TYPES = ['REG_SZ', 'REG_EXPAND_SZ', 'REG_DWORD', 'REG_QWORD', 'REG_MULTI_SZ', 'REG_BINARY'];

/** A Registry.pol value. REG_MULTI_SZ data is a list; the editor holds it as text. */
interface RegEntry {
  key: string;
  value: string;
  type: string;
  data: string | number | string[];
}

interface GpoInfo {
  guid: string;
  dn: string;
  name: string;
  path: string;
  computer_version: number;
  user_version: number;
  computer_enabled: boolean;
  user_enabled: boolean;
  created: string;
  modified: string;
  wmi_filter?: string;
  links: { container: string; name: string; order: number; enforced: boolean; disabled: boolean }[];
}

function RegistryEditor({ guid, scope }: { guid: string; scope: 'machine' | 'user' }) {
  const path = `${scope === 'user' ? 'User' : 'Machine'}/Registry.pol`;
  const [entries, setEntries] = useState<RegEntry[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [edit, setEdit] = useState<(RegEntry & { idx?: number }) | null>(null);
  const [dirty, setDirty] = useState(false);
  const { notify } = useUi();
  const load = () => api.get<{ entries?: RegEntry[] }>('/api/gpo/file', { guid, path }).then((r) => { setEntries(r.entries || []); setDirty(false); })
    .catch((e) => { if (/No such file|cannot find|not exist/i.test(errorText(e))) setEntries([]); else setError(e); });
  useEffect(() => { setEntries(null); setError(null); load(); }, [guid, scope]); // eslint-disable-line
  const save = async () => {
    try { const r = await api.put<{ version: number }>('/api/gpo/file', { guid, path, entries }); notify.success(`Saved (version ${r.version})`); setDirty(false); } catch (e) { notify.error(e); }
  };
  const commit = () => {
    if (!edit || !entries) return;
    const e = { ...edit };
    if (['REG_DWORD', 'REG_QWORD'].includes(e.type)) e.data = parseInt(String(e.data), 10) || 0;
    if (e.type === 'REG_MULTI_SZ' && typeof e.data === 'string') e.data = e.data.split('\n').filter(Boolean);
    const list = [...entries];
    if (e.idx === undefined) list.push(e); else list[e.idx] = e;
    delete e.idx;
    setEntries(list); setDirty(true); setEdit(null);
  };
  if (error) return <ErrorBar error={error} />;
  if (!entries) return <Loading />;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <Text size={200}>Administrative-template / registry settings stored in <code>{path}</code>. Saving bumps the GPO version and registers the registry client-side extension.</Text>
      <CommandBar items={[
        { label: 'Add value', icon: <AddRegular />, onClick: () => setEdit({ key: 'Software\\Policies\\', value: '', type: 'REG_DWORD', data: '' }) },
        { label: 'Save', icon: <SaveRegular />, primary: true, disabled: !dirty, onClick: save },
        { label: 'Reload', icon: <ArrowSyncRegular />, onClick: load },
      ]} />
      <DataTable compact rows={entries.map((e, idx) => ({ ...e, idx }))} getKey={(r) => r.idx} empty="No registry settings" onOpen={(r) => setEdit({ ...r, data: Array.isArray(r.data) ? r.data.join('\n') : r.data })}
        columns={[
          { key: 'key', label: 'Key', primary: true, render: (r) => <span style={{ fontFamily: 'monospace', fontSize: 12 }}>{r.key}</span> },
          { key: 'value', label: 'Value name', render: (r) => <span style={{ fontFamily: 'monospace', fontSize: 12 }}>{r.value || '(default)'}</span> },
          { key: 'type', label: 'Type' },
          { key: 'data', label: 'Data', render: (r) => <span style={{ fontFamily: 'monospace', fontSize: 12 }}>{Array.isArray(r.data) ? r.data.join('; ') : String(r.data)}</span> },
          { key: 'x', label: '', render: (r) => <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={(ev) => { ev.stopPropagation(); setEntries(entries.filter((_, i) => i !== r.idx)); setDirty(true); }} /> },
        ]} />
      {edit && (
        <SimpleDialog open title={edit.idx === undefined ? 'Add registry value' : 'Edit registry value'} onClose={() => setEdit(null)}
          actions={<><Button appearance="primary" disabled={!edit.key} onClick={commit}>OK</Button><Button onClick={() => setEdit(null)}>Cancel</Button></>}>
          <TextField label={`Key (under ${scope === 'user' ? 'HKCU' : 'HKLM'})`} value={edit.key} onChange={(v) => setEdit({ ...edit, key: v })} />
          <TextField label="Value name" value={edit.value} onChange={(v) => setEdit({ ...edit, value: v })} hint="Special names like **del.Name and **delvals. are supported" />
          <SelectField label="Type" value={edit.type} onChange={(v) => setEdit({ ...edit, type: v })} options={REG_TYPES.map((t) => ({ value: t, label: t }))} />
          <Field label={edit.type === 'REG_MULTI_SZ' ? 'Data (one string per line)' : edit.type === 'REG_BINARY' ? 'Data (hex)' : 'Data'}>
            <Textarea value={String(edit.data ?? '')} onChange={(e) => setEdit({ ...edit, data: e.target.value })} rows={edit.type === 'REG_MULTI_SZ' ? 4 : 1} />
          </Field>
        </SimpleDialog>
      )}
    </div>
  );
}

interface FileEntry {
  name: string;
  dir?: boolean;
  size?: number;
  mtime?: string;
}

function FileBrowser({ guid }: { guid: string }) {
  const [path, setPath] = useState('');
  const listing = useAsync(() => api.get<{ entries: FileEntry[] }>('/api/gpo/files', { guid, path }), [guid, path]);
  const [file, setFile] = useState<{ path: string; encoding: string } | null>(null);
  const [content, setContent] = useState('');
  const [newFile, setNewFile] = useState<string | null>(null);
  const { notify } = useUi();
  const openFile = async (name: string) => {
    const p = path ? `${path}/${name}` : name;
    try {
      const r = await api.get<{ kind: string; encoding: string; content: string; size: number }>('/api/gpo/file', { guid, path: p });
      if (r.kind === 'text') { setFile({ path: p, encoding: r.encoding }); setContent(r.content); } else if (r.kind === 'pol') notify.info('Registry.pol', 'Use the Computer/User registry tabs to edit Registry.pol files.');
      else notify.info('Binary file', `${r.size} bytes — not editable here.`);
    } catch (e) { notify.error(e); }
  };
  const save = async () => {
    if (!file) return;
    try { const r = await api.put<{ version: number }>('/api/gpo/file', { guid, path: file.path, content, encoding: file.encoding }); notify.success(`Saved (version ${r.version})`); listing.reload(); } catch (e) { notify.error(e); }
  };
  if (file) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <Button icon={<ArrowLeftRegular />} onClick={() => setFile(null)}>Back</Button>
          <Text weight="semibold" style={{ fontFamily: 'monospace' }}>{file.path}</Text>
          <Badge appearance="outline">{file.encoding}</Badge>
          <div style={{ flex: 1 }} />
          <Button appearance="primary" icon={<SaveRegular />} onClick={save}>Save & bump version</Button>
        </div>
        <Textarea value={content} onChange={(e) => setContent(e.target.value)} rows={24} style={{ fontFamily: 'Cascadia Code, Consolas, monospace', fontSize: 12 }} />
      </div>
    );
  }
  const crumbs = path ? path.split('/') : [];
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ display: 'flex', gap: 4, alignItems: 'center', flexWrap: 'wrap' }}>
        <Button size="small" appearance="subtle" onClick={() => setPath('')}>{`{${guid.replace(/[{}]/g, '')}}`}</Button>
        {crumbs.map((c, i) => <React.Fragment key={i}>/<Button size="small" appearance="subtle" onClick={() => setPath(crumbs.slice(0, i + 1).join('/'))}>{c}</Button></React.Fragment>)}
        <div style={{ flex: 1 }} />
        <Button size="small" icon={<AddRegular />} onClick={() => setNewFile(path ? `${path}/` : 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf')}>New file</Button>
      </div>
      <ErrorBar error={listing.error} />
      <DataTable compact rows={listing.data?.entries} loading={listing.loading} getKey={(r) => r.name} onOpen={(r) => (r.dir ? setPath(path ? `${path}/${r.name}` : r.name) : openFile(r.name))}
        columns={[
          { key: 'name', label: 'Name', primary: true, render: (r) => <span style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}>{r.dir ? <FolderRegular /> : <DocumentRegular />}{r.name}</span> },
          { key: 'size', label: 'Size', render: (r) => (r.dir ? '' : `${r.size} B`) },
          { key: 'mtime', label: 'Modified', render: (r) => fmtDate(r.mtime) },
        ]} />
      {newFile !== null && (
        <SimpleDialog open title="New file in GPO" onClose={() => setNewFile(null)}
          actions={<><Button appearance="primary" onClick={() => { setFile({ path: newFile.replace(/^\/+/, ''), encoding: /\.inf$/i.test(newFile) ? 'utf-16' : 'utf-8' }); setContent(/gpttmpl\.inf$/i.test(newFile) ? '[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature="$CHICAGO$"\r\nRevision=1\r\n' : ''); setNewFile(null); }}>Create</Button><Button onClick={() => setNewFile(null)}>Cancel</Button></>}>
          <TextField label="Path inside the GPO" value={newFile} onChange={setNewFile} hint="e.g. Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf or Machine/Scripts/scripts.ini" />
        </SimpleDialog>
      )}
    </div>
  );
}

function GpoDrawer({ gpo, onClose, onChanged }: { gpo: GpoInfo; onClose: () => void; onChanged: () => void }) {
  const [tab, setTab] = useState('overview');
  const [report, setReport] = useState<{ format?: string; content?: string; error?: unknown } | null>(null);
  const [linkTo, setLinkTo] = useState('');
  const [rename, setRename] = useState<string | null>(null);
  const { notify, confirm } = useUi();
  const call = async (fn: () => Promise<unknown>, msg: string) => { try { await fn(); notify.success(msg); onChanged(); } catch (e) { notify.error(e); } };
  useEffect(() => {
    if (tab === 'report' && !report) api.get('/api/gpo/report', { guid: gpo.guid }).then(setReport).catch((e) => setReport({ error: e }));
  }, [tab, report, gpo.guid]);
  return (
    <OverlayDrawer open position="end" size="large" style={{ width: 'min(1000px, 100vw)' }} onOpenChange={(_, d) => !d.open && onClose()}>
      <DrawerHeader><DrawerHeaderTitle action={<Button appearance="subtle" icon={<DismissRegular />} onClick={onClose} />}>{gpo.name}</DrawerHeaderTitle></DrawerHeader>
      <DrawerBody>
        <TabList selectedValue={tab} onTabSelect={(_, d) => setTab(String(d.value))} size="small">
          <Tab value="overview">Overview</Tab>
          <Tab value="links">Links</Tab>
          <Tab value="machine">Computer registry</Tab>
          <Tab value="user">User registry</Tab>
          <Tab value="files">SYSVOL files</Tab>
          <Tab value="report">Settings report</Tab>
        </TabList>
        <div style={{ paddingTop: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
          {tab === 'overview' && (
            <>
              <KeyValues items={[
                ['GUID', <code key="g">{gpo.guid}</code>], ['SYSVOL path', <code key="p">{gpo.path}</code>],
                ['Computer version', gpo.computer_version], ['User version', gpo.user_version],
                ['Created', fmtDate(gpo.created)], ['Modified', fmtDate(gpo.modified)], ['WMI filter', gpo.wmi_filter || 'None'],
              ]} />
              <Switch label="Computer configuration settings enabled" checked={gpo.computer_enabled} onChange={(_, d) => call(() => api.post('/api/gpo/status', { guid: gpo.guid, computer_enabled: !!d.checked, user_enabled: gpo.user_enabled }), 'Status updated')} />
              <Switch label="User configuration settings enabled" checked={gpo.user_enabled} onChange={(_, d) => call(() => api.post('/api/gpo/status', { guid: gpo.guid, computer_enabled: gpo.computer_enabled, user_enabled: !!d.checked }), 'Status updated')} />
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <Button icon={<EditRegular />} onClick={() => setRename(gpo.name)}>Rename</Button>
                <Button icon={<DeleteRegular />} onClick={async () => { if (await confirm({ title: 'Delete GPO', message: `Delete "${gpo.name}"? All links to it are removed too.`, danger: true })) { await call(() => api.del('/api/gpo', { guid: gpo.guid }), 'GPO deleted'); onClose(); } }}>Delete GPO</Button>
              </div>
            </>
          )}
          {tab === 'links' && (
            <>
              <DataTable compact rows={gpo.links} getKey={(r) => r.container} empty="Not linked anywhere"
                columns={[
                  { key: 'container', label: 'Linked to', render: (r) => ouPath(r.container) },
                  { key: 'order', label: 'Link order' },
                  { key: 'enforced', label: 'Enforced', render: (r) => (r.enforced ? 'Yes' : 'No') },
                  { key: 'disabled', label: 'Link enabled', render: (r) => (r.disabled ? 'No' : 'Yes') },
                  { key: 'x', label: '', render: (r) => <Button size="small" appearance="subtle" icon={<DeleteRegular />} onClick={() => call(() => api.del('/api/gpo/link', { container: r.container, gpo_dn: gpo.dn }), 'Link removed')} /> },
                ]} />
              <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
                <div style={{ flex: 1 }}><OuPicker label="Link to OU or domain" value={linkTo} onChange={setLinkTo} /></div>
                <Button appearance="primary" icon={<LinkRegular />} disabled={!linkTo} onClick={() => call(() => api.post('/api/gpo/link', { container: linkTo, gpo_dn: gpo.dn }), 'Linked').then(() => setLinkTo(''))}>Link</Button>
              </div>
            </>
          )}
          {tab === 'machine' && <RegistryEditor guid={gpo.guid} scope="machine" />}
          {tab === 'user' && <RegistryEditor guid={gpo.guid} scope="user" />}
          {tab === 'files' && <FileBrowser guid={gpo.guid} />}
          {tab === 'report' && (!report ? <Loading label="Generating report…" /> : report.error ? <ErrorBar error={report.error} /> : report.format === 'html'
            ? <iframe title="report" sandbox="" srcDoc={report.content} style={{ width: '100%', height: '70vh', border: `1px solid ${tokens.colorNeutralStroke2}`, background: 'white' }} />
            : <Mono maxHeight="70vh">{report.content}</Mono>)}
        </div>
      </DrawerBody>
      {rename !== null && (
        <SimpleDialog open title="Rename GPO" onClose={() => setRename(null)} actions={<><Button appearance="primary" onClick={() => call(() => api.post('/api/gpo/rename', { guid: gpo.guid, name: rename }), 'Renamed').then(() => setRename(null))}>Rename</Button><Button onClick={() => setRename(null)}>Cancel</Button></>}>
          <TextField label="Name" value={rename} onChange={setRename} />
        </SimpleDialog>
      )}
    </OverlayDrawer>
  );
}

export default function Gpo() {
  const { data, loading, error, reload } = useAsync(() => api.get<GpoInfo[]>('/api/gpo'), []);
  const [q, setQ] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const [create, setCreate] = useState<{ name: string; link_to: string } | null>(null);
  const [view, setView] = useState('gpos');
  const [container, setContainer] = useState('');
  const { notify } = useUi();
  const rows = (data || []).filter((g) => !q || g.name.toLowerCase().includes(q.toLowerCase()));
  const current = open ? (data || []).find((g) => g.guid === open) : null;
  const doCreate = async () => {
    try { await api.post('/api/gpo', create); notify.success('GPO created'); setCreate(null); reload(); } catch (e) { notify.error(e); }
  };
  return (
    <Page title="Group Policy" description="Create, link and edit Group Policy Objects."
      commands={[
        { label: 'New GPO', icon: <AddRegular />, onClick: () => setCreate({ name: '', link_to: '' }) },
        { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload },
      ]}>
      <TabList selectedValue={view} onTabSelect={(_, d) => setView(String(d.value))}>
        <Tab value="gpos">Group Policy Objects</Tab>
        <Tab value="containers">Links by OU</Tab>
      </TabList>
      <ErrorBar error={error} />
      {view === 'gpos' ? (
        <>
          <Input placeholder="Filter" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 280 }} />
          <DataTable rows={rows} loading={loading} getKey={(r) => r.guid} onOpen={(r) => setOpen(r.guid)}
            columns={[
              { key: 'name', label: 'Name', primary: true },
              { key: 'status', label: 'Status', render: (r) => (r.computer_enabled && r.user_enabled ? <Badge color="success" appearance="tint">Enabled</Badge> : !r.computer_enabled && !r.user_enabled ? <Badge color="danger" appearance="tint">All settings disabled</Badge> : <Badge color="warning" appearance="tint">{r.computer_enabled ? 'User settings disabled' : 'Computer settings disabled'}</Badge>) },
              { key: 'links', label: 'Links', render: (r) => r.links.length, sort: (r) => r.links.length },
              { key: 'linked', label: 'Linked to', render: (r) => r.links.map((l) => l.name).join(', ') },
              { key: 'ver', label: 'Version (C/U)', render: (r) => `${r.computer_version} / ${r.user_version}` },
              { key: 'modified', label: 'Modified', render: (r) => fmtDate(r.modified) },
            ]} />
        </>
      ) : (
        <>
          <OuPicker label="Container" value={container} onChange={setContainer} />
          {container && <GpoLinksTab dn={container} key={container} />}
        </>
      )}
      {current && <GpoDrawer gpo={current} onClose={() => setOpen(null)} onChanged={reload} />}
      {create && (
        <SimpleDialog open title="New Group Policy Object" onClose={() => setCreate(null)} actions={<><Button appearance="primary" disabled={!create.name} onClick={doCreate}>Create</Button><Button onClick={() => setCreate(null)}>Cancel</Button></>}>
          <TextField label="Name" value={create.name} onChange={(v) => setCreate({ ...create, name: v })} />
          <OuPicker label="Link to (optional)" value={create.link_to} onChange={(v) => setCreate({ ...create, link_to: v })} />
        </SimpleDialog>
      )}
    </Page>
  );
}
