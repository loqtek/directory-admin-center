import React, { useEffect, useMemo, useState } from 'react';
import {
  Avatar, Badge, Button, Checkbox, Combobox, DrawerBody, DrawerHeader, DrawerHeaderTitle, Field, Input,
  OverlayDrawer, Option, Radio, RadioGroup, Switch, Tab, TabList, Text, Textarea, Tooltip, tokens, Dropdown,
} from '@fluentui/react-components';
import {
  DismissRegular, KeyRegular, LockOpenRegular, ArrowMoveRegular, DeleteRegular, EditRegular, PersonDeleteRegular,
  AddRegular, ArrowSyncRegular, SaveRegular, EyeRegular, CheckmarkRegular, ProhibitedRegular,
  ArrowUpRegular, ArrowDownRegular, LinkDismissRegular,
} from '@fluentui/react-icons';
import { useNavigate } from 'react-router-dom';
import { api } from '../api.ts';
import {
  CommandBar, DataTable, ErrorBar, Info, KeyValues, Loading, ObjectPicker, SelectField, SimpleDialog, StatusBadge,
  TextField, kindIcon, useAsync, useUi, useUpnSuffixes, invalidateOuCache,
} from './common.tsx';
import { DeleteDialog, MoveDialog, ResetPasswordDialog } from './dialogs.tsx';
import { MsForAdUser } from './M365.tsx';
import { MailForAdUser } from './MailAccounts.tsx';
import { useAuth } from '../App.tsx';
import { all, dnName, fmtDate, first, ouPath, parentDn, prettyValue } from '../util.ts';
import type { Command } from './common.tsx';
import type { DirEntry, DirObject } from '../types.ts';

/** /api/dir/object: an entry with all its attributes, plus what kind of object it is. */
export interface PanelObject extends DirEntry {
  kind: string;
}

/** A field of an attribute form; kind 'dn' shows an object picker. */
interface AttrField {
  attr: string;
  label: string;
  multi?: boolean;
  long?: boolean;
  hint?: string;
  readOnly?: boolean;
  kind?: 'dn';
  types?: string;
}

// ------------------------------------------------------------------ attribute form
function AttrForm({ obj, fields, onSaved, columns = 2 }: { obj: PanelObject; fields: AttrField[]; onSaved?: () => void; columns?: number }) {
  const initial: Record<string, string> = useMemo(() => Object.fromEntries(fields.map((f) => [f.attr, f.multi ? all(obj, f.attr).join('\n') : String(first(obj, f.attr, ''))])), [obj, fields]);
  const [vals, setVals] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { notify } = useUi();
  useEffect(() => { setVals(initial); }, [initial]);
  const dirty = fields.filter((f) => (vals[f.attr] ?? '') !== (initial[f.attr] ?? ''));
  const save = async () => {
    setBusy(true); setError(null);
    try {
      const changes = dirty.map((f) => {
        const v = vals[f.attr] ?? '';
        const values = f.multi ? v.split('\n').map((x) => x.trim()).filter(Boolean) : v ? [v] : [];
        return { attr: f.attr, op: 'replace', values };
      });
      await api.patch('/api/dir/object', { dn: obj.dn, changes });
      notify.success('Saved');
      onSaved?.();
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'grid', gridTemplateColumns: `repeat(${columns}, 1fr)`, gap: 12 }}>
        {fields.map((f) => (f.kind === 'dn' ? (
          <div key={f.attr} style={{ gridColumn: 'span 1' }}>
            <ObjectPicker label={f.label} types={f.types || 'user'} value={vals[f.attr]} onChange={(v) => setVals({ ...vals, [f.attr]: v || '' })} />
          </div>
        ) : f.multi || f.long ? (
          <Field key={f.attr} label={f.label} hint={f.multi ? 'One value per line' : f.hint} style={{ gridColumn: '1 / -1' }}>
            <Textarea value={vals[f.attr] ?? ''} onChange={(e) => setVals({ ...vals, [f.attr]: e.target.value })} rows={3} />
          </Field>
        ) : (
          <TextField key={f.attr} label={f.label} hint={f.hint} value={vals[f.attr]} onChange={(v) => setVals({ ...vals, [f.attr]: v })} disabled={f.readOnly} />
        )))}
      </div>
      <ErrorBar error={error} />
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Button appearance="primary" icon={<SaveRegular />} disabled={!dirty.length || busy} onClick={save}>Save changes</Button>
        {dirty.length > 0 && <Button onClick={() => setVals(initial)}>Discard</Button>}
      </div>
    </div>
  );
}

const USER_GENERAL: AttrField[] = [
  { attr: 'givenName', label: 'First name' }, { attr: 'initials', label: 'Initials' }, { attr: 'sn', label: 'Last name' },
  { attr: 'displayName', label: 'Display name' }, { attr: 'description', label: 'Description' },
  { attr: 'physicalDeliveryOfficeName', label: 'Office' }, { attr: 'telephoneNumber', label: 'Telephone number' },
  { attr: 'mail', label: 'Email' }, { attr: 'wWWHomePage', label: 'Web page' },
  { attr: 'otherTelephone', label: 'Other telephone numbers', multi: true },
];
const ADDRESS: AttrField[] = [
  { attr: 'streetAddress', label: 'Street', long: true }, { attr: 'postOfficeBox', label: 'P.O. Box' },
  { attr: 'l', label: 'City' }, { attr: 'st', label: 'State/province' }, { attr: 'postalCode', label: 'ZIP/Postal code' },
  { attr: 'co', label: 'Country/region' }, { attr: 'c', label: 'Country code (2-letter)' },
];
const TELEPHONES: AttrField[] = [
  { attr: 'homePhone', label: 'Home' }, { attr: 'pager', label: 'Pager' }, { attr: 'mobile', label: 'Mobile' },
  { attr: 'facsimileTelephoneNumber', label: 'Fax' }, { attr: 'ipPhone', label: 'IP phone' }, { attr: 'info', label: 'Notes', long: true },
];
const ORGANIZATION: AttrField[] = [
  { attr: 'title', label: 'Job title' }, { attr: 'department', label: 'Department' }, { attr: 'company', label: 'Company' },
  { attr: 'employeeID', label: 'Employee ID' }, { attr: 'employeeType', label: 'Employee type' },
  { attr: 'manager', label: 'Manager', kind: 'dn', types: 'user,contact' },
];
const PROFILE: AttrField[] = [
  { attr: 'profilePath', label: 'Profile path' }, { attr: 'scriptPath', label: 'Logon script' },
  { attr: 'homeDrive', label: 'Home drive (e.g. H:)' }, { attr: 'homeDirectory', label: 'Home folder' },
];
const UNIX: AttrField[] = [
  { attr: 'uidNumber', label: 'UID number' }, { attr: 'gidNumber', label: 'GID number' },
  { attr: 'loginShell', label: 'Login shell' }, { attr: 'unixHomeDirectory', label: 'Unix home directory' },
];

// ------------------------------------------------------------------ account tab (users & computers)
/** /api/accounts/details */
interface AccountDetails {
  account_kind: 'user' | 'computer' | 'dc' | 'rodc';
  flags: Record<string, boolean>;
  must_change: boolean;
  cannot_change_password: boolean;
  accountExpires?: string;
  locked?: boolean;
  password_expired?: boolean;
  pwdLastSet?: string;
  passwordExpires?: string;
  lastLogon?: string;
  badPwdCount?: number;
  badPasswordTime?: string;
  logonCount?: number;
  resultantPSO?: string;
  primaryGroup?: string;
  objectSid: string;
  objectGUID: string;
  whenCreated?: string;
  whenChanged?: string;
  delegation: 'none' | 'unconstrained' | 'constrained';
  delegation_any_protocol: boolean;
  allowed_to_delegate_to: string[];
}

function AccountTab({ obj, reload }: { obj: PanelObject; reload: () => void }) {
  const { data, loading, error, reload: reloadAcc } = useAsync(() => api.get<AccountDetails>('/api/accounts/details', { dn: obj.dn }), [obj.dn]);
  const [flags, setFlags] = useState<Record<string, boolean> | null>(null);
  const [extra, setExtra] = useState<{ must_change?: boolean; cannot_change_password?: boolean }>({});
  const [expires, setExpires] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const { notify } = useUi();
  useEffect(() => {
    if (data) {
      setFlags({ ...data.flags });
      setExtra({ must_change: data.must_change, cannot_change_password: data.cannot_change_password });
      setExpires(data.accountExpires ? data.accountExpires.slice(0, 10) : '');
    }
  }, [data]);
  if (loading || !flags || !data) return <Loading />;
  const save = async () => {
    setBusy(true); setErr(null);
    try {
      const changed = Object.fromEntries(Object.entries(flags).filter(([k, v]) => v !== data.flags[k]));
      await api.post('/api/accounts/flags', {
        dn: obj.dn, flags: changed,
        must_change: extra.must_change !== data.must_change ? extra.must_change : null,
        cannot_change_password: extra.cannot_change_password !== data.cannot_change_password ? extra.cannot_change_password : null,
      });
      const oldExp = data.accountExpires ? data.accountExpires.slice(0, 10) : '';
      if (expires !== oldExp) await api.post('/api/accounts/expires', { dn: obj.dn, expires: expires ? `${expires}T23:59:59Z` : null });
      notify.success('Account options saved');
      reloadAcc(); reload();
    } catch (e) { setErr(e); } finally { setBusy(false); }
  };
  const opt = (k: string, label: string) => <Checkbox key={k} label={label} checked={!!flags[k]} onChange={(_, d) => setFlags({ ...flags, [k]: !!d.checked })} />;
  const ak = data.account_kind;
  if (ak === 'dc' || ak === 'rodc' || ak === 'computer') {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <ErrorBar error={error} />
        <KeyValues items={[
          ['Status', <StatusBadge ok={!data.flags.ACCOUNTDISABLE} />],
          ['Account type', ak === 'dc' ? 'Domain controller' : ak === 'rodc' ? 'Read-only domain controller' : 'Workstation or server'],
          ['Machine password last set', fmtDate(data.pwdLastSet) || 'Never'],
          ['Last logon (replicated)', fmtDate(data.lastLogon) || 'Never'],
          ['Primary group', data.primaryGroup ? dnName(data.primaryGroup) : ''],
          ['SID', <code key="sid">{data.objectSid}</code>], ['GUID', <code key="guid">{data.objectGUID}</code>],
          ['Created', fmtDate(data.whenCreated)], ['Modified', fmtDate(data.whenChanged)],
        ]} />
        {ak === 'computer' ? (
          <>
            <Info>The computer changes its own account password automatically (every 30 days by default), so the password and logon options for users don't apply here. If the machine has lost its trust with the domain, use <b>Reset account</b> and rejoin it.</Info>
            <Checkbox label="Account is disabled (the computer can't authenticate to the domain)" checked={!!flags.ACCOUNTDISABLE} onChange={(_, d) => setFlags({ ...flags, ACCOUNTDISABLE: !!d.checked })} />
            <ErrorBar error={err} />
            <div><Button appearance="primary" icon={<SaveRegular />} disabled={busy || flags.ACCOUNTDISABLE === data.flags.ACCOUNTDISABLE} onClick={save}>Save</Button></div>
            <DelegationSection dn={obj.dn} data={data} onSaved={() => { reloadAcc(); reload(); }} />
          </>
        ) : (
          <Info>This is a domain controller account. Its options and delegation are managed by Active Directory and can't be changed here.</Info>
        )}
      </div>
    );
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ErrorBar error={error} />
      <KeyValues items={[
        ['Status', <span style={{ display: 'inline-flex', gap: 6 }}><StatusBadge ok={!data.flags.ACCOUNTDISABLE} />{data.locked && <Badge color="danger">Locked out</Badge>}{data.password_expired && <Badge color="warning">Password expired</Badge>}</span>],
        ['Password last set', data.must_change ? 'Must change at next logon' : fmtDate(data.pwdLastSet)],
        ['Password expires', data.flags.DONT_EXPIRE_PASSWORD ? 'Never' : fmtDate(data.passwordExpires)],
        ['Last logon (replicated)', fmtDate(data.lastLogon) || 'Never'],
        ['Bad password count', `${data.badPwdCount}${data.badPasswordTime ? ` (last ${fmtDate(data.badPasswordTime)})` : ''}`],
        ['Logon count', data.logonCount],
        ['Account expires', data.accountExpires ? fmtDate(data.accountExpires) : 'Never'],
        ['Resultant password policy', data.resultantPSO ? dnName(data.resultantPSO) : 'Default domain policy'],
        ['Primary group', data.primaryGroup ? dnName(data.primaryGroup) : ''],
        ['SID', <code key="sid">{data.objectSid}</code>], ['GUID', <code key="guid">{data.objectGUID}</code>],
        ['Created', fmtDate(data.whenCreated)], ['Modified', fmtDate(data.whenChanged)],
      ]} />
      <Text weight="semibold">Account options</Text>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 4 }}>
        <Checkbox label="Account is disabled" checked={!!flags.ACCOUNTDISABLE} onChange={(_, d) => setFlags({ ...flags, ACCOUNTDISABLE: !!d.checked })} />
        <Checkbox label="User must change password at next logon" checked={!!extra.must_change} onChange={(_, d) => setExtra({ ...extra, must_change: !!d.checked })} />
        <Checkbox label="User cannot change password" checked={!!extra.cannot_change_password} onChange={(_, d) => setExtra({ ...extra, cannot_change_password: !!d.checked })} />
        {opt('DONT_EXPIRE_PASSWORD', 'Password never expires')}
        {opt('ENCRYPTED_TEXT_PWD_ALLOWED', 'Store password using reversible encryption')}
        {opt('SMARTCARD_REQUIRED', 'Smart card is required for interactive logon')}
        {opt('NOT_DELEGATED', 'Account is sensitive and cannot be delegated')}
        {opt('USE_DES_KEY_ONLY', 'Use only Kerberos DES encryption types')}
        {opt('DONT_REQ_PREAUTH', 'Do not require Kerberos preauthentication')}
        {opt('PASSWD_NOTREQD', 'Password not required')}
      </div>
      <Field label="Account expires (end of day, UTC)" hint="Leave empty for never">
        <Input type="date" value={expires} onChange={(e) => setExpires(e.target.value)} style={{ maxWidth: 220 }} />
      </Field>
      <ErrorBar error={err} />
      <div><Button appearance="primary" icon={<SaveRegular />} disabled={busy} onClick={save}>Save account options</Button></div>
      {(all(obj, 'servicePrincipalName').length > 0 || data.delegation !== 'none') && (
        <DelegationSection dn={obj.dn} data={data} onSaved={() => { reloadAcc(); reload(); }} />
      )}
    </div>
  );
}

// Same choices as the ADUC Delegation tab (computers, and user service accounts with SPNs).
function DelegationSection({ dn, data, onSaved }: { dn: string; data: AccountDetails; onSaved: () => void }) {
  const [mode, setMode] = useState(data.delegation);
  const [anyProto, setAnyProto] = useState(data.delegation_any_protocol);
  const [services, setServices] = useState(data.allowed_to_delegate_to.join('\n'));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const { notify, confirm } = useUi();
  const list = services.split('\n').map((s) => s.trim()).filter(Boolean);
  const dirty = mode !== data.delegation || anyProto !== data.delegation_any_protocol || list.join('\n') !== data.allowed_to_delegate_to.join('\n');
  const save = async () => {
    if (mode === 'unconstrained' && !(await confirm({ title: 'Unconstrained delegation', danger: true,
      message: 'This account will be able to impersonate any user who authenticates to it, to any service. Attackers who compromise it gain those tickets. Prefer constrained delegation.' }))) return;
    setBusy(true); setErr(null);
    try { await api.post('/api/accounts/delegation', { dn, mode, any_protocol: anyProto, services: list }); notify.success('Delegation saved'); onSaved(); } catch (e) { setErr(e); } finally { setBusy(false); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <Text weight="semibold">Delegation</Text>
      <RadioGroup value={mode} onChange={(_, d) => setMode(d.value as AccountDetails['delegation'])}>
        <Radio value="none" label="Do not trust for delegation" />
        <Radio value="unconstrained" label="Trust for delegation to any service (Kerberos only), unconstrained, not recommended" />
        <Radio value="constrained" label="Trust for delegation to specified services only" />
      </RadioGroup>
      {mode === 'constrained' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, paddingLeft: 28 }}>
          <RadioGroup value={anyProto ? 'any' : 'kerberos'} onChange={(_, d) => setAnyProto(d.value === 'any')}>
            <Radio value="kerberos" label="Use Kerberos only" />
            <Radio value="any" label="Use any authentication protocol (protocol transition)" />
          </RadioGroup>
          <Field label="Services this account can present delegated credentials to (one SPN per line)" hint="e.g. cifs/fs01.corp.example.com or http/intranet.corp.example.com">
            <Textarea rows={4} value={services} onChange={(e) => setServices(e.target.value)} textarea={{ spellCheck: false, style: { fontFamily: 'Cascadia Code, Consolas, monospace', fontSize: 12 } }} />
          </Field>
        </div>
      )}
      <ErrorBar error={err} />
      <div><Button icon={<SaveRegular />} disabled={busy || !dirty} onClick={save}>Save delegation</Button></div>
    </div>
  );
}

// ------------------------------------------------------------------ membership tabs
interface Member extends DirObject {
  primary?: boolean;
}

interface MembershipResult {
  errors: { dn: string; error: string }[];
}

export function MembersTab({ dn }: { dn: string }) {
  const { data, loading, error, reload } = useAsync(() => api.get<Member[]>('/api/objects/members', { dn }), [dn]);
  const [sel, setSel] = useState(new Set<string>());
  const [adding, setAdding] = useState<string[]>([]);
  const { notify, confirm } = useUi();
  const add = async () => {
    try { const r = await api.post<MembershipResult>('/api/groups/members', { group: dn, add: adding }); if (r.errors.length) notify.error(new Error(r.errors.map((e) => e.error).join('\n'))); else notify.success('Members added'); setAdding([]); reload(); } catch (e) { notify.error(e); }
  };
  const remove = async () => {
    if (!(await confirm({ title: 'Remove members', message: `Remove ${sel.size} member(s) from this group?` }))) return;
    try { await api.post('/api/groups/members', { group: dn, remove: [...sel] }); setSel(new Set()); reload(); notify.success('Members removed'); } catch (e) { notify.error(e); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <div style={{ flex: 1 }}><ObjectPicker label="Add members" types="user,group,computer,contact" multiple value={adding} onChange={setAdding} /></div>
        <Button appearance="primary" icon={<AddRegular />} disabled={!adding.length} onClick={add}>Add</Button>
      </div>
      <CommandBar items={[{ label: 'Remove', icon: <DeleteRegular />, disabled: !sel.size, onClick: remove }, { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload }]} />
      <ErrorBar error={error} />
      <DataTable compact loading={loading} rows={(data || []).filter((m) => !m.primary)} selection={sel} onSelectionChange={setSel} empty="No members"
        columns={[
          { key: 'name', label: 'Name', render: (r) => <span style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}>{kindIcon(r.kind)}{r.displayName || r.name}</span> },
          { key: 'kind', label: 'Type' },
          { key: 'sAMAccountName', label: 'Account' },
          { key: 'dn', label: 'Location', render: (r) => ouPath(parentDn(r.dn)) },
        ]} />
      {(data || []).some((m) => m.primary) && <Text size={200}>{(data || []).filter((m) => m.primary).length} additional member(s) have this as their primary group.</Text>}
    </div>
  );
}

export function MemberOfTab({ dn }: { dn: string }) {
  const [nested, setNested] = useState(false);
  const { data, loading, error, reload } = useAsync(() => api.get<DirObject[]>('/api/objects/memberof', { dn, nested }), [dn, nested]);
  const [sel, setSel] = useState(new Set<string>());
  const [adding, setAdding] = useState<string[]>([]);
  const { notify, confirm } = useUi();
  const add = async () => {
    try { const r = await api.post<MembershipResult>('/api/objects/memberof', { dn, add: adding }); if (r.errors.length) notify.error(new Error(r.errors.map((e) => e.error).join('\n'))); else notify.success('Added to groups'); setAdding([]); reload(); } catch (e) { notify.error(e); }
  };
  const remove = async () => {
    if (!(await confirm({ title: 'Remove from groups', message: `Remove from ${sel.size} group(s)?` }))) return;
    try { await api.post('/api/objects/memberof', { dn, remove: [...sel] }); setSel(new Set()); reload(); } catch (e) { notify.error(e); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <div style={{ flex: 1 }}><ObjectPicker label="Add to groups" types="group" multiple value={adding} onChange={setAdding} /></div>
        <Button appearance="primary" icon={<AddRegular />} disabled={!adding.length} onClick={add}>Add</Button>
      </div>
      <CommandBar items={[
        { label: 'Remove', icon: <DeleteRegular />, disabled: !sel.size || nested, onClick: remove },
        { render: <Switch label="Show nested (effective) membership" checked={nested} onChange={(_, d) => setNested(!!d.checked)} /> },
      ]} />
      <ErrorBar error={error} />
      <DataTable compact loading={loading} rows={data} selection={nested ? undefined : sel} onSelectionChange={nested ? undefined : setSel} empty="Not a member of any group (other than the primary group)"
        columns={[
          { key: 'name', label: 'Group' },
          { key: 'description', label: 'Description' },
          { key: 'dn', label: 'Location', render: (r) => ouPath(parentDn(r.dn)) },
        ]} />
    </div>
  );
}

// ------------------------------------------------------------------ attribute editor
interface SchemaAttr {
  name: string;
  single?: boolean;
  syntax?: string;
  description?: string;
  system?: boolean;
}

let schemaCache: { attributes: SchemaAttr[] } | null = null;
export function AttributeEditor({ obj, onSaved }: { obj: PanelObject; onSaved?: () => void }) {
  const [filter, setFilter] = useState('');
  const [edit, setEdit] = useState<{ attr: string; text: string; isNew?: boolean } | null>(null);
  const [schema, setSchema] = useState(schemaCache);
  const { notify } = useUi();
  useEffect(() => { if (!schemaCache) api.get<{ attributes: SchemaAttr[] }>('/api/dir/schema').then((s) => { schemaCache = s; setSchema(s); }).catch(() => {}); }, []);
  const attrMeta: Record<string, SchemaAttr> = useMemo(() => Object.fromEntries((schema?.attributes || []).map((a) => [a.name.toLowerCase(), a])), [schema]);
  const rows = Object.entries(obj.attributes || {})
    .filter(([k]) => !filter || k.toLowerCase().includes(filter.toLowerCase()))
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => ({ attr: k, values: v }));
  const save = async () => {
    if (!edit) return;
    try {
      const values = edit.text.split('\n').map((x) => x.replace(/\r$/, '')).filter((x) => x !== '');
      await api.patch('/api/dir/object', { dn: obj.dn, changes: [{ attr: edit.attr, op: 'replace', values }] });
      notify.success(`${edit.attr} updated`); setEdit(null); onSaved?.();
    } catch (e) { notify.error(e); }
  };
  const isBinary = (vals: unknown[]) => vals.some((v) => v && typeof v === 'object');
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Input placeholder="Filter attributes" value={filter} onChange={(e) => setFilter(e.target.value)} style={{ flex: 1 }} />
        <Button icon={<AddRegular />} onClick={() => setEdit({ attr: '', text: '', isNew: true })}>Add attribute</Button>
      </div>
      <DataTable compact rows={rows} getKey={(r) => r.attr} pageSize={500} onOpen={(r) => !isBinary(r.values) && setEdit({ attr: r.attr, text: r.values.join('\n') })}
        columns={[
          { key: 'attr', label: 'Attribute', primary: true, width: 240 },
          { key: 'values', label: 'Value', render: (r) => <span style={{ fontFamily: 'monospace', fontSize: 12, wordBreak: 'break-all' }}>{r.values.slice(0, 5).map((v) => prettyValue(r.attr, v)).join('; ')}{r.values.length > 5 ? ` … (+${r.values.length - 5})` : ''}</span> },
        ]} />
      {edit && (
        <SimpleDialog open title={edit.isNew ? 'Add attribute value' : `Edit ${edit.attr}`} onClose={() => setEdit(null)}
          actions={<><Button appearance="primary" disabled={!edit.attr} onClick={save}>Save</Button><Button onClick={() => setEdit(null)}>Cancel</Button></>}>
          {edit.isNew && (
            <Field label="Attribute (LDAP display name)">
              <Combobox freeform value={edit.attr} onChange={(e) => setEdit({ ...edit, attr: e.target.value })} onOptionSelect={(_, d) => setEdit({ ...edit, attr: d.optionValue || '' })}>
                {(schema?.attributes || []).filter((a) => !a.system && (!edit.attr || a.name.toLowerCase().includes(edit.attr.toLowerCase()))).slice(0, 50)
                  .map((a) => <Option key={a.name} value={a.name}>{a.name}</Option>)}
              </Combobox>
            </Field>
          )}
          {attrMeta[edit.attr.toLowerCase()] && (
            <Text size={200}>{attrMeta[edit.attr.toLowerCase()].single ? 'Single-valued' : 'Multi-valued'} · syntax {attrMeta[edit.attr.toLowerCase()].syntax}{attrMeta[edit.attr.toLowerCase()].description ? ` · ${attrMeta[edit.attr.toLowerCase()].description}` : ''}</Text>
          )}
          <Field label="Values (one per line). Empty clears the attribute.">
            <Textarea value={edit.text} onChange={(e) => setEdit({ ...edit, text: e.target.value })} rows={8} style={{ fontFamily: 'monospace' }} />
          </Field>
        </SimpleDialog>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ security (ACL) tab
const RIGHT_OPTIONS: [string, number][] = [
  ['Full control', 0xF01FF], ['Read', 0x20094], ['Write', 0x20028], ['Create all child objects', 0x1],
  ['Delete all child objects', 0x2], ['Read property', 0x10], ['Write property', 0x20], ['Validated write', 0x8],
  ['Extended right / control access', 0x100], ['List contents', 0x4], ['Delete', 0x10000], ['Delete subtree', 0x40],
  ['Modify permissions', 0x40000], ['Modify owner', 0x80000], ['Read permissions', 0x20000],
];
const APPLIES = [
  { value: '0', label: 'This object only', flags: 0 },
  { value: '2', label: 'This object and all descendant objects', flags: 0x2 },
  { value: '10', label: 'All descendant objects only', flags: 0x2 | 0x8 },
];

interface Ace {
  type: string;
  trustee: string;
  rights?: string[];
  flags: number;
  inherited?: boolean;
  object_type_name?: string;
  inherited_object_type_name?: string;
}

interface Security {
  owner_name: string;
  protected_from_deletion: boolean;
  inheritance_disabled: boolean;
  aces: Ace[];
  guids: { guid: string; name?: string }[];
}

interface NewAce {
  type: string;
  trustee: string;
  mask: number;
  applies: string;
  object_type: string;
  inherited_object_type: string;
}

const CLASS_NAMES = ['user', 'group', 'computer', 'organizationalUnit', 'contact', 'inetOrgPerson'];

export function SecurityTab({ dn }: { dn: string }) {
  const { data, loading, error, reload } = useAsync(() => api.get<Security>('/api/dir/security', { dn }), [dn]);
  const [sel, setSel] = useState(new Set<number>());
  const [adding, setAdding] = useState<NewAce | null>(null);
  const { notify, confirm } = useUi();
  const put = async (body: object, msg: string) => {
    try { await api.put('/api/dir/security', { dn, ...body }); notify.success(msg); setSel(new Set()); reload(); } catch (e) { notify.error(e); }
  };
  if (loading) return <Loading />;
  if (error || !data) return <ErrorBar error={error} />;
  const rows = data.aces.map((a, i) => ({ ...a, idx: i }));
  const addAce = async () => {
    if (!adding) return;
    const applies = APPLIES.find((x) => x.value === adding.applies) || APPLIES[0];
    await put({ add: [{ type: adding.type, trustee_dn: adding.trustee, mask: adding.mask, flags: applies.flags, object_type: adding.object_type || null, inherited_object_type: adding.inherited_object_type || null }] }, 'Permission added');
    setAdding(null);
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <KeyValues items={[['Owner', data.owner_name]]} />
      <div style={{ display: 'flex', gap: 24, flexWrap: 'wrap' }}>
        <Switch label="Protect object from accidental deletion" checked={data.protected_from_deletion}
          onChange={(_, d) => put({ protected_from_deletion: !!d.checked }, !!d.checked ? 'Protected' : 'Protection removed')} />
        <Switch label="Disable inheritance (convert inherited to explicit)" checked={data.inheritance_disabled}
          onChange={async (_, d) => { if (await confirm({ title: !!d.checked ? 'Disable inheritance' : 'Enable inheritance', message: !!d.checked ? 'Inherited permissions will be converted into explicit permissions on this object.' : 'Permissions from parent containers will apply again.' })) put({ inheritance_disabled: !!d.checked }, 'Inheritance updated'); }} />
      </div>
      <CommandBar items={[
        { label: 'Add permission', icon: <AddRegular />, onClick: () => setAdding({ type: 'allow', trustee: '', mask: 0x20094, applies: '0', object_type: '', inherited_object_type: '' }) },
        { label: 'Remove', icon: <DeleteRegular />, disabled: !sel.size || rows.some((r) => sel.has(r.idx) && r.inherited), onClick: async () => { if (await confirm({ title: 'Remove permissions', message: `Remove ${sel.size} permission entr${sel.size === 1 ? 'y' : 'ies'}?`, danger: true })) put({ remove: [...sel] }, 'Permissions removed'); } },
        { label: 'Refresh', icon: <ArrowSyncRegular />, onClick: reload },
      ]} />
      <DataTable compact rows={rows} getKey={(r) => r.idx} selection={sel} onSelectionChange={setSel} pageSize={500}
        columns={[
          { key: 'type', label: 'Type', render: (r) => <Badge appearance="tint" color={r.type.startsWith('deny') ? 'danger' : 'success'}>{r.type.startsWith('deny') ? 'Deny' : r.type.startsWith('audit') ? 'Audit' : 'Allow'}</Badge>, width: 80 },
          { key: 'trustee', label: 'Principal' },
          { key: 'rights', label: 'Access', render: (r) => (r.rights || []).join(', ').toLowerCase().replace(/_/g, ' ') },
          { key: 'object_type_name', label: 'Property / right', render: (r) => r.object_type_name || '' },
          { key: 'inherited_object_type_name', label: 'Applies to objects', render: (r) => r.inherited_object_type_name || (r.flags & 0x2 ? 'This & descendants' : 'This object') },
          { key: 'inherited', label: 'Inherited', render: (r) => (r.inherited ? 'Yes' : ''), width: 80 },
        ]} />
      {adding && (
        <SimpleDialog open title="Add permission" onClose={() => setAdding(null)}
          actions={<><Button appearance="primary" disabled={!adding.trustee || !adding.mask} onClick={addAce}>Add</Button><Button onClick={() => setAdding(null)}>Cancel</Button></>}>
          <ObjectPicker label="Principal" types="user,group,computer" value={adding.trustee} onChange={(v) => setAdding({ ...adding, trustee: v })} required />
          <SelectField label="Type" value={adding.type} onChange={(v) => setAdding({ ...adding, type: v })} options={[{ value: 'allow', label: 'Allow' }, { value: 'deny', label: 'Deny' }]} />
          <SelectField label="Applies to" value={adding.applies} onChange={(v) => setAdding({ ...adding, applies: v })} options={APPLIES} />
          <Field label="Permissions">
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 2 }}>
              {RIGHT_OPTIONS.map(([label, bit]) => (
                <Checkbox key={label} label={label} checked={(adding.mask & bit) === bit}
                  onChange={(_, d) => setAdding({ ...adding, mask: !!d.checked ? adding.mask | bit : adding.mask & ~bit })} />
              ))}
            </div>
          </Field>
          <Field label="Property, property set or extended right (optional)" hint="E.g. 'Reset Password' with Extended right, or 'member' with Write property">
            <Combobox freeform placeholder="Any" onOptionSelect={(_, d) => setAdding({ ...adding, object_type: d.optionValue || '' })}>
              {data.guids.map((g) => <Option key={g.guid} value={g.guid} text={g.name || g.guid}>{g.name}</Option>)}
            </Combobox>
          </Field>
          <Field label="Only for descendant objects of class (optional)">
            <Combobox freeform placeholder="All object types" onOptionSelect={(_, d) => setAdding({ ...adding, inherited_object_type: d.optionValue || '' })}>
              {data.guids.filter((g) => CLASS_NAMES.includes(g.name || '')).map((g) => <Option key={g.guid} value={g.guid} text={g.name || g.guid}>{g.name}</Option>)}
            </Combobox>
          </Field>
        </SimpleDialog>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ group policy links tab (OUs/domain)
interface GpoLink {
  dn: string;
  name: string;
  order: number;
  enforced: boolean;
  disabled: boolean;
}

export function GpoLinksTab({ dn }: { dn: string }) {
  const { data, loading, error, reload } = useAsync(() => api.get<{ links: GpoLink[]; block_inheritance: boolean }>('/api/gpo/links', { container: dn }), [dn]);
  const gpos = useAsync(() => api.get<{ dn: string; name: string }[]>('/api/gpo'), []);
  const [pick, setPick] = useState('');
  const { notify } = useUi();
  const call = async (fn: () => Promise<unknown>, msg: string) => { try { await fn(); notify.success(msg); reload(); } catch (e) { notify.error(e); } };
  if (loading) return <Loading />;
  const links = data?.links || [];
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <ErrorBar error={error} />
      <Switch label="Block inheritance" checked={!!data?.block_inheritance}
        onChange={(_, d) => call(() => api.post('/api/gpo/block-inheritance', { container: dn, block: !!d.checked }), 'Inheritance setting saved')} />
      <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <Field label="Link an existing GPO" style={{ flex: 1 }}>
          <Dropdown placeholder="Select a GPO" value={(gpos.data || []).find((g) => g.dn === pick)?.name || ''} onOptionSelect={(_, d) => setPick(d.optionValue || '')}>
            {(gpos.data || []).map((g) => <Option key={g.dn} value={g.dn}>{g.name}</Option>)}
          </Dropdown>
        </Field>
        <Button appearance="primary" icon={<AddRegular />} disabled={!pick} onClick={() => call(() => api.post('/api/gpo/link', { container: dn, gpo_dn: pick }), 'GPO linked').then(() => setPick(''))}>Link</Button>
      </div>
      <DataTable compact rows={links} getKey={(r) => r.dn} empty="No GPOs linked"
        columns={[
          { key: 'order', label: 'Order', width: 60 },
          { key: 'name', label: 'GPO' },
          { key: 'enforced', label: 'Enforced', render: (r) => <Switch checked={r.enforced} onChange={(_, d) => call(() => api.post('/api/gpo/link', { container: dn, gpo_dn: r.dn, enforced: !!d.checked, disabled: r.disabled }), 'Link updated')} /> },
          { key: 'disabled', label: 'Link enabled', render: (r) => <Switch checked={!r.disabled} onChange={(_, d) => call(() => api.post('/api/gpo/link', { container: dn, gpo_dn: r.dn, enforced: r.enforced, disabled: !d.checked }), 'Link updated')} /> },
          {
            key: 'actions', label: '', render: (r) => (
              <span style={{ display: 'inline-flex' }}>
                <Tooltip content="Move up" relationship="label"><Button size="small" appearance="subtle" icon={<ArrowUpRegular />} disabled={r.order === 1} onClick={() => call(() => api.post('/api/gpo/link', { container: dn, gpo_dn: r.dn, enforced: r.enforced, disabled: r.disabled, order: r.order - 1 }), 'Order changed')} /></Tooltip>
                <Tooltip content="Move down" relationship="label"><Button size="small" appearance="subtle" icon={<ArrowDownRegular />} disabled={r.order === links.length} onClick={() => call(() => api.post('/api/gpo/link', { container: dn, gpo_dn: r.dn, enforced: r.enforced, disabled: r.disabled, order: r.order + 1 }), 'Order changed')} /></Tooltip>
                <Tooltip content="Delete link" relationship="label"><Button size="small" appearance="subtle" icon={<LinkDismissRegular />} onClick={() => call(() => api.del('/api/gpo/link', { container: dn, gpo_dn: r.dn }), 'Link removed')} /></Tooltip>
              </span>
            ),
          },
        ]} />
    </div>
  );
}

// ------------------------------------------------------------------ computer LAPS
interface Laps {
  legacy?: { password: string; expires: string };
  windows?: { account: string; password: string; expires: string };
  encrypted?: boolean;
}

function LapsBox({ dn }: { dn: string }) {
  const [data, setData] = useState<Laps | null>(null);
  const [error, setError] = useState<unknown>(null);
  const show = () => api.get<Laps>('/api/computers/laps', { dn }).then(setData).catch(setError);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <Text weight="semibold">Local administrator password (LAPS)</Text>
      {!data && <div><Button icon={<EyeRegular />} onClick={show}>Show LAPS password</Button></div>}
      <ErrorBar error={error} />
      {data && !data.legacy && !data.windows && <Text>{data.encrypted ? 'The Windows LAPS password is encrypted and cannot be read over LDAP.' : 'No LAPS password is stored (or you lack permission to read it).'}</Text>}
      {data?.windows && <KeyValues items={[['Account', data.windows.account], ['Password', <code key="pw" style={{ userSelect: 'all' }}>{data.windows.password}</code>], ['Expires', fmtDate(data.windows.expires)]]} />}
      {data?.legacy && <KeyValues items={[['Password (legacy LAPS)', <code key="pw" style={{ userSelect: 'all' }}>{data.legacy.password}</code>], ['Expires', fmtDate(data.legacy.expires)]]} />}
    </div>
  );
}

// ------------------------------------------------------------------ the panel
const TAB_LABELS: Record<string, string> = { overview: 'Overview', account: 'Account', general: 'General', address: 'Address', organization: 'Organization', telephones: 'Telephones', profile: 'Profile', memberof: 'Member of', members: 'Members', unix: 'UNIX attributes', attributes: 'Attribute editor', security: 'Security', gpo: 'Group Policy', m365: 'Microsoft 365', google: 'Google', stalwart: 'Mail server' };

const TABS_OF_KIND: Record<string, string[]> = {
  user: ['overview', 'account', 'general', 'address', 'organization', 'telephones', 'profile', 'memberof', 'unix', 'attributes', 'security'],
  computer: ['overview', 'account', 'general', 'memberof', 'attributes', 'security'],
  group: ['overview', 'general', 'members', 'memberof', 'attributes', 'security'],
  contact: ['overview', 'general', 'address', 'organization', 'memberof', 'attributes', 'security'],
  ou: ['overview', 'general', 'gpo', 'attributes', 'security'],
  domain: ['overview', 'gpo', 'attributes', 'security'],
};

export default function ObjectPanel({ dn, open, onClose, onChanged }: { dn: string; open?: boolean; onClose: () => void; onChanged?: () => void }) {
  const [curDn, setCurDn] = useState(dn);
  useEffect(() => { setCurDn(dn); }, [dn]);
  const { data: obj, loading, error, reload } = useAsync(() => (curDn ? api.get<PanelObject>('/api/dir/object', { dn: curDn }) : null), [curDn]);
  const [tab, setTab] = useState('overview');
  const [dialog, setDialog] = useState<'reset' | 'move' | 'delete' | 'rename' | null>(null);
  const [renameTo, setRenameTo] = useState('');
  const suffixes = useUpnSuffixes();
  const { notify } = useUi();
  const nav = useNavigate();
  useEffect(() => { setTab('overview'); }, [curDn]);

  const kind = obj?.kind;
  const changed = () => { reload(); onChanged?.(); };
  const uac = +first(obj, 'userAccountControl', 0);
  const enabled = !(uac & 2);

  const doEnable = async (on: boolean) => {
    try { await api.post('/api/accounts/enable', { dns: [curDn], enabled: on }); notify.success(on ? 'Enabled' : 'Disabled'); changed(); } catch (e) { notify.error(e); }
  };
  const doUnlock = async () => { try { await api.post('/api/users/unlock', { dns: [curDn] }); notify.success('Unlocked'); changed(); } catch (e) { notify.error(e); } };
  const doRename = async () => {
    try { const r = await api.post<{ dn: string }>('/api/dir/rename', { dn: curDn, name: renameTo, display_name: kind === 'user' }); setCurDn(r.dn); setDialog(null); notify.success('Renamed'); invalidateOuCache(); onChanged?.(); } catch (e) { notify.error(e); }
  };

  const { me } = useAuth();
  const tabs = [...((kind && TABS_OF_KIND[kind]) || ['overview', 'attributes', 'security']), ...(kind === 'user' && me.m365 ? ['m365'] : []), ...(kind === 'user' ? (me.linked || []).filter((x) => x !== 'microsoft') : [])];

  const commands: Command[] = obj ? [
    kind === 'user' && { label: 'Reset password', icon: <KeyRegular />, onClick: () => setDialog('reset') },
    (kind === 'user' || kind === 'computer') && (enabled
      ? { label: 'Disable', icon: <ProhibitedRegular />, onClick: () => doEnable(false) }
      : { label: 'Enable', icon: <CheckmarkRegular />, onClick: () => doEnable(true) }),
    kind === 'user' && { label: 'Unlock', icon: <LockOpenRegular />, onClick: doUnlock },
    kind === 'user' && { label: 'Offboard', icon: <PersonDeleteRegular />, onClick: () => nav(`/macros/offboard?user=${encodeURIComponent(curDn)}`) },
    { label: 'Rename', icon: <EditRegular />, onClick: () => { setRenameTo(dnName(curDn)); setDialog('rename'); } },
    { label: 'Move', icon: <ArrowMoveRegular />, onClick: () => setDialog('move') },
    { label: 'Delete', icon: <DeleteRegular />, onClick: () => setDialog('delete') },
  ] : [];

  const title = obj ? first(obj, 'displayName') || first(obj, 'name') || dnName(curDn) : dnName(curDn || '');

  return (
    <OverlayDrawer open={open} onOpenChange={(_, d) => { if (!d.open) onClose(); }} position="end" size="large" style={{ width: 'min(920px, 100vw)' }}>
      <DrawerHeader>
        <DrawerHeaderTitle action={<Button appearance="subtle" icon={<DismissRegular />} onClick={onClose} aria-label="Close" />}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 12 }}>
            {kind === 'user' || kind === 'contact' ? <Avatar name={title} size={48} color="colorful" /> : <span style={{ fontSize: 32, display: 'flex' }}>{kindIcon(kind)}</span>}
            <span>
              <div>{title}</div>
              <Text size={200} style={{ color: tokens.colorNeutralForeground3, fontWeight: 400 }}>{first(obj, 'userPrincipalName') || first(obj, 'mail') || ouPath(parentDn(curDn || ''))}</Text>
            </span>
          </span>
        </DrawerHeaderTitle>
      </DrawerHeader>
      <DrawerBody>
        {loading && !obj && <Loading />}
        <ErrorBar error={error} />
        {obj && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <CommandBar items={commands} />
            <TabList selectedValue={tab} onTabSelect={(_, d) => setTab(String(d.value))} size="small" style={{ flexWrap: 'wrap' }}>
              {tabs.map((t) => <Tab key={t} value={t}>{TAB_LABELS[t]}</Tab>)}
            </TabList>
            <div style={{ paddingTop: 8 }}>
              {tab === 'overview' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                  <KeyValues items={[
                    ['Distinguished name', <code key="dn" style={{ fontSize: 12 }}>{obj.dn}</code>],
                    ['Location', ouPath(parentDn(obj.dn))],
                    (kind === 'user' || kind === 'computer') && ['Status', <StatusBadge ok={enabled} />],
                    kind === 'user' && ['Username', first(obj, 'sAMAccountName')],
                    kind === 'user' && ['Email', first(obj, 'mail')],
                    kind === 'user' && ['Job title', first(obj, 'title')],
                    kind === 'user' && ['Department', first(obj, 'department')],
                    kind === 'user' && ['Manager', first(obj, 'manager') ? dnName(first(obj, 'manager')) : ''],
                    kind === 'computer' && ['DNS name', first(obj, 'dNSHostName')],
                    kind === 'computer' && ['Operating system', `${first(obj, 'operatingSystem')} ${first(obj, 'operatingSystemVersion')}`],
                    kind === 'group' && ['Members', all(obj, 'member').length],
                    ['Description', first(obj, 'description')],
                    ['Object class', all(obj, 'objectClass').join(', ')],
                    ['Created', fmtDate(first(obj, 'whenCreated'))],
                    ['Modified', fmtDate(first(obj, 'whenChanged'))],
                  ]} />
                  {kind === 'computer' && <LapsBox dn={obj.dn} />}
                  {kind === 'user' && all(obj, 'directReports').length > 0 && (
                    <KeyValues items={[['Direct reports', all(obj, 'directReports').map(dnName).join(', ')]]} />
                  )}
                </div>
              )}
              {tab === 'account' && <AccountTab obj={obj} reload={changed} />}
              {tab === 'general' && kind === 'user' && (
                <AttrForm obj={obj} onSaved={changed} fields={[...USER_GENERAL, { attr: 'userPrincipalName', label: 'User logon name (UPN)', hint: suffixes?.suffixes.length ? `Can end in ${suffixes.all.map((s) => `@${s}`).join(', ')}` : undefined }, { attr: 'sAMAccountName', label: 'Pre-Windows 2000 logon name' }]} />
              )}
              {tab === 'general' && kind === 'group' && (
                <GroupGeneral obj={obj} onSaved={changed} />
              )}
              {tab === 'general' && kind === 'computer' && (
                <AttrForm obj={obj} onSaved={changed} fields={[{ attr: 'description', label: 'Description' }, { attr: 'location', label: 'Location' }, { attr: 'dNSHostName', label: 'DNS host name' }, { attr: 'managedBy', label: 'Managed by', kind: 'dn', types: 'user,group' }, { attr: 'servicePrincipalName', label: 'Service principal names', multi: true }]} />
              )}
              {tab === 'general' && kind === 'contact' && (
                <AttrForm obj={obj} onSaved={changed} fields={USER_GENERAL.filter((f) => f.attr !== 'otherTelephone')} />
              )}
              {tab === 'general' && kind === 'ou' && (
                <AttrForm obj={obj} onSaved={changed} fields={[{ attr: 'description', label: 'Description' }, { attr: 'managedBy', label: 'Managed by', kind: 'dn', types: 'user,group' }, ...ADDRESS]} />
              )}
              {tab === 'address' && <AttrForm obj={obj} onSaved={changed} fields={ADDRESS} />}
              {tab === 'organization' && <AttrForm obj={obj} onSaved={changed} fields={ORGANIZATION} />}
              {tab === 'telephones' && <AttrForm obj={obj} onSaved={changed} fields={TELEPHONES} />}
              {tab === 'profile' && <AttrForm obj={obj} onSaved={changed} fields={PROFILE} />}
              {tab === 'unix' && <AttrForm obj={obj} onSaved={changed} fields={UNIX} />}
              {tab === 'members' && <MembersTab dn={obj.dn} />}
              {tab === 'memberof' && <MemberOfTab dn={obj.dn} />}
              {tab === 'attributes' && <AttributeEditor obj={obj} onSaved={changed} />}
              {tab === 'security' && <SecurityTab dn={obj.dn} />}
              {tab === 'gpo' && <GpoLinksTab dn={obj.dn} />}
              {tab === 'm365' && <MsForAdUser obj={obj} onChanged={changed} />}
              {(tab === 'google' || tab === 'stalwart') && <MailForAdUser key={tab} p={tab} obj={obj} onChanged={changed} />}
            </div>
          </div>
        )}
      </DrawerBody>
      {dialog === 'reset' && <ResetPasswordDialog dn={curDn} open onClose={() => setDialog(null)} onDone={changed} />}
      {dialog === 'move' && <MoveDialog dns={[curDn]} open onClose={() => setDialog(null)} onDone={(res?: { new_dn?: string }[]) => { if (res?.[0]?.new_dn) setCurDn(res[0].new_dn); onChanged?.(); }} />}
      {dialog === 'delete' && <DeleteDialog dns={[curDn]} open onClose={() => setDialog(null)} onDone={() => { onChanged?.(); onClose(); }} />}
      {dialog === 'rename' && (
        <SimpleDialog open title="Rename" onClose={() => setDialog(null)} actions={<><Button appearance="primary" disabled={!renameTo} onClick={doRename}>Rename</Button><Button onClick={() => setDialog(null)}>Cancel</Button></>}>
          <TextField label="New name" value={renameTo} onChange={setRenameTo} />
          {kind === 'user' && <Text size={200}>The display name is updated too. Logon names are on the General tab.</Text>}
        </SimpleDialog>
      )}
    </OverlayDrawer>
  );
}

function GroupGeneral({ obj, onSaved }: { obj: PanelObject; onSaved: () => void }) {
  const gt = (+first(obj, 'groupType', 0)) >>> 0;
  const [scope, setScope] = useState(gt & 8 ? 'universal' : gt & 2 ? 'global' : 'domainlocal');
  const [security, setSecurity] = useState(!!(gt & 0x80000000));
  const { notify } = useUi();
  const saveType = async () => {
    try { await api.post('/api/groups/type', { dn: obj.dn, scope, security }); notify.success('Group type updated'); onSaved(); } catch (e) { notify.error(e); }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <AttrForm obj={obj} onSaved={onSaved} fields={[{ attr: 'sAMAccountName', label: 'Group name (pre-Windows 2000)' }, { attr: 'description', label: 'Description' }, { attr: 'mail', label: 'Email' }, { attr: 'info', label: 'Notes', long: true }, { attr: 'managedBy', label: 'Managed by', kind: 'dn', types: 'user,group' }]} />
      <Text weight="semibold">Group scope & type</Text>
      <div style={{ display: 'flex', gap: 12, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <SelectField label="Scope" value={scope} onChange={setScope} options={[{ value: 'global', label: 'Global' }, { value: 'domainlocal', label: 'Domain local' }, { value: 'universal', label: 'Universal' }]} />
        <SelectField label="Type" value={security ? 's' : 'd'} onChange={(v) => setSecurity(v === 's')} options={[{ value: 's', label: 'Security' }, { value: 'd', label: 'Distribution' }]} />
        <Button onClick={saveType}>Apply</Button>
      </div>
    </div>
  );
}
