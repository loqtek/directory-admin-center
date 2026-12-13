import React, { useEffect, useState } from 'react';
import { Button, Field, Input, Text, Textarea, tokens } from '@fluentui/react-components';
import { ChevronDownRegular, ChevronRightRegular, AddRegular, ArrowSyncRegular, DeleteRegular, ArrowMoveRegular, SearchRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { DataTable, ErrorBar, Page, SimpleDialog, TextField, kindIcon, useAsync, useUi } from '../components/common.tsx';
import ObjectPanel from '../components/ObjectPanel.tsx';
import { DeleteDialog, MoveDialog } from '../components/dialogs.tsx';
import type { DirEntry } from '../types.ts';

interface Node {
  dn: string;
  name: string;
  kind: string;
  objectClass?: string;
  description?: string;
}

function TreeNode({ node, depth, selected, onSelect }: { node: Node; depth: number; selected?: string; onSelect: (n: Node) => void }) {
  const [open, setOpen] = useState(depth === 0 && node.kind === 'domain');
  const [children, setChildren] = useState<Node[] | null>(null);
  useEffect(() => {
    if (open && children === null) api.get('/api/dir/children', { dn: node.dn, containers_only: true }).then(setChildren).catch(() => setChildren([]));
  }, [open, children, node.dn]);
  return (
    <>
      <div onClick={() => onSelect(node)} style={{
        display: 'flex', alignItems: 'center', gap: 4, paddingLeft: depth * 16, height: 28, cursor: 'pointer', whiteSpace: 'nowrap',
        background: selected === node.dn ? tokens.colorNeutralBackground1Selected : undefined, borderRadius: 4,
      }}>
        <span onClick={(e) => { e.stopPropagation(); setOpen(!open); }} style={{ display: 'flex', width: 20 }}>{open ? <ChevronDownRegular /> : <ChevronRightRegular />}</span>
        <span style={{ display: 'flex' }}>{kindIcon(node.kind)}</span>
        <Text size={300}>{node.name}</Text>
      </div>
      {open && children?.map((c) => <TreeNode key={c.dn} node={c} depth={depth + 1} selected={selected} onSelect={onSelect} />)}
    </>
  );
}

export default function Explorer() {
  const roots = useAsync(() => api.get<Node[]>('/api/dir/children', { dn: '' }), []);
  const [current, setCurrent] = useState<Node | null>(null);
  const [filter, setFilter] = useState('');
  const [ldapFilter, setLdapFilter] = useState('');
  const [searchResults, setSearchResults] = useState<DirEntry[] | null>(null);
  const kids = useAsync<Node[]>(() => (current ? api.get<Node[]>('/api/dir/children', { dn: current.dn }) : []), [current?.dn]);
  const [open, setOpen] = useState<string | null>(null);
  const [sel, setSel] = useState(new Set<string>());
  const [dialog, setDialog] = useState<'create' | 'move' | 'delete' | null>(null);
  const [create, setCreate] = useState({ rdn: 'CN=', objectClass: 'container', attributes: '{\n}' });
  const { notify } = useUi();

  const doCreate = async () => {
    try {
      const attrs = JSON.parse(create.attributes || '{}');
      if (!current) return;
      await api.post('/api/dir/object', { parent: current.dn, rdn: create.rdn, objectClass: create.objectClass.split(',').map((x) => x.trim()), attributes: attrs });
      notify.success('Object created'); setDialog(null); kids.reload();
    } catch (e) { notify.error(e); }
  };
  const runSearch = async () => {
    try { setSearchResults(await api.get<DirEntry[]>('/api/dir/search', { filter: ldapFilter, base: current?.dn || '', attrs: 'name,objectClass,description', limit: 2000 })); } catch (e) { notify.error(e); }
  };

  const rows: Node[] = (searchResults ? searchResults.map((r) => ({ dn: r.dn, name: (r.attributes.name || [''])[0], kind: '', objectClass: (r.attributes.objectClass || []).slice(-1)[0], description: (r.attributes.description || [''])[0] })) : (kids.data || []))
    .filter((r) => !filter || r.name.toLowerCase().includes(filter.toLowerCase()));

  return (
    <Page title="Directory explorer" description="Browse every naming context and edit any object or attribute (ADSI Edit equivalent).">
      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(240px, 320px) 1fr', gap: 16, minHeight: 500 }}>
        <div style={{ border: `1px solid ${tokens.colorNeutralStroke2}`, borderRadius: 4, padding: 8, overflow: 'auto', maxHeight: 'calc(100vh - 200px)' }}>
          <ErrorBar error={roots.error} />
          {(roots.data || []).map((r) => <TreeNode key={r.dn} node={r} depth={0} selected={current?.dn} onSelect={(n) => { setCurrent(n); setSearchResults(null); setSel(new Set()); }} />)}
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>
          {current ? (
            <>
              <Text weight="semibold" style={{ wordBreak: 'break-all' }}>{current.dn}</Text>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <Button icon={<AddRegular />} onClick={() => setDialog('create')}>New object</Button>
                <Button icon={<ArrowSyncRegular />} onClick={() => { setSearchResults(null); kids.reload(); }}>Refresh</Button>
                <Button icon={<ArrowMoveRegular />} disabled={!sel.size} onClick={() => setDialog('move')}>Move</Button>
                <Button icon={<DeleteRegular />} disabled={!sel.size} onClick={() => setDialog('delete')}>Delete</Button>
                <Button onClick={() => setOpen(current.dn)}>Properties of this container</Button>
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <Input placeholder="Filter by name" value={filter} onChange={(e) => setFilter(e.target.value)} />
                <Input style={{ flex: 1 }} placeholder="LDAP filter search below this container, e.g. (&(objectClass=user)(mail=*))" value={ldapFilter} onChange={(e) => setLdapFilter(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && runSearch()} />
                <Button icon={<SearchRegular />} disabled={!ldapFilter} onClick={runSearch}>Search</Button>
              </div>
              {searchResults && <Text size={200}>Showing LDAP search results ({searchResults.length}). <a href="#" onClick={(e) => { e.preventDefault(); setSearchResults(null); }}>Back to children</a></Text>}
              <ErrorBar error={kids.error} />
              <DataTable rows={rows} loading={kids.loading} selection={sel} onSelectionChange={setSel} onOpen={(r) => setOpen(r.dn)}
                columns={[
                  { key: 'name', label: 'Name', primary: true, render: (r) => <span style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}>{kindIcon(r.kind)}{r.name}</span> },
                  { key: 'objectClass', label: 'Class' },
                  { key: 'description', label: 'Description' },
                ]} />
            </>
          ) : <Text>Select a container on the left.</Text>}
        </div>
      </div>
      {open && <ObjectPanel dn={open} open onClose={() => setOpen(null)} onChanged={kids.reload} />}
      {dialog === 'move' && <MoveDialog dns={[...sel]} open onClose={() => setDialog(null)} onDone={kids.reload} />}
      {dialog === 'delete' && <DeleteDialog dns={[...sel]} open onClose={() => setDialog(null)} onDone={kids.reload} />}
      {dialog === 'create' && current && (
        <SimpleDialog open title="Create object" onClose={() => setDialog(null)} actions={<><Button appearance="primary" onClick={doCreate}>Create</Button><Button onClick={() => setDialog(null)}>Cancel</Button></>}>
          <Text size={200}>Parent: {current.dn}</Text>
          <TextField label="RDN" value={create.rdn} onChange={(v) => setCreate({ ...create, rdn: v })} hint="e.g. CN=MyObject or OU=Branch" />
          <TextField label="objectClass (comma separated)" value={create.objectClass} onChange={(v) => setCreate({ ...create, objectClass: v })} />
          <Field label="Attributes (JSON object)" hint='e.g. {"description": "x", "member": ["CN=...", "CN=..."]}'>
            <Textarea rows={6} value={create.attributes} onChange={(e) => setCreate({ ...create, attributes: e.target.value })} style={{ fontFamily: 'monospace' }} />
          </Field>
        </SimpleDialog>
      )}
    </Page>
  );
}
