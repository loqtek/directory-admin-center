import React, { useEffect, useState } from 'react';
import { Badge, Button, Card, CardHeader, Checkbox, Field, Input, Spinner, Switch, Text, Textarea, tokens } from '@fluentui/react-components';
import { AddRegular, DeleteRegular, EditRegular, MailRegular, SaveRegular, SearchRegular } from '@fluentui/react-icons';
import { api } from '../api.ts';
import { ErrorBar, Info, Loading, Mono, SelectField, SimpleDialog, TextField, useAsync, useUi } from './common.tsx';
import { fmtTs } from '../util.ts';

interface Rule {
  id: string;
  group: string;
  label: string;
  hint: string;
  bell: boolean;
  email: boolean;
  number?: number;
  number_label: string | null;
}

interface Custom {
  id: string;
  name: string;
  source: string;
  text: string;
  severity: string;
  bell: boolean;
  email: boolean;
  enabled: boolean;
  /** For DC logs: which DC (0 = all) and which log. */
  dc_id: number;
  log: string;
}

interface Email {
  enabled: boolean;
  host: string;
  port: number;
  security: string;
  verify_tls: boolean;
  username: string;
  password: string;
  has_password?: boolean;
  sender: string;
  to: string[];
  group_minutes: number;
  send_resolved: boolean;
  console_url: string;
}

/** /api/settings/alerts */
interface AlertsView {
  rules: Rule[];
  custom: Custom[];
  email: Email;
  sources: { id: string; label: string }[];
  logs: { id: string; label: string }[];
  dcs: { id: number; name: string }[];
  service_account: boolean;
  checked: number;
  ad_ok: boolean | null;
}

const grid: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12, alignItems: 'start' };
const muted: React.CSSProperties = { color: tokens.colorNeutralForeground3 };
const cols: React.CSSProperties = { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) 64px 64px', gap: 8, alignItems: 'center' };
const EXAMPLES: Record<string, string> = {
  console: 'For example user.delete, gpo.*failed, or a person\'s name',
  ad: 'For example deleted group, OU=Finance, or changed*servicePrincipalName',
  dclog: 'For example NT_STATUS_ACCOUNT_LOCKED_OUT, or panic',
};
const NEW: Custom = { id: '', name: '', source: 'console', text: '', severity: 'warning', bell: true, email: false, enabled: true, dc_id: 0, log: 'samba' };

function CustomDialog({ v: start, o, onClose, onSave }: { v: Custom; o: AlertsView; onClose: () => void; onSave: (c: Custom) => void }) {
  const [v, setV] = useState(start);
  const [tried, setTried] = useState<{ checked: number; count: number; sample: string[]; where: string } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof Custom>(k: K) => (x: Custom[K]) => { setV((p) => ({ ...p, [k]: x })); setTried(null); };
  const tryIt = async () => {
    setBusy(true); setError(null);
    try { setTried(await api.post('/api/settings/alerts/try', { source: v.source, text: v.text })); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <SimpleDialog open wide title={start.name ? `Edit ${start.name}` : 'New custom alert'} onClose={onClose}
      actions={<><Button appearance="primary" disabled={!v.name.trim() || !v.text.replace(/[* ]/g, '')} onClick={() => onSave(v)}>OK</Button><Button onClick={onClose}>Cancel</Button></>}>
      <div style={grid}>
        <TextField label="Name" required value={v.name} onChange={set('name')} placeholder="Someone deleted a group" />
        <SelectField label="Importance" value={v.severity} onChange={set('severity')} options={[{ value: 'error', label: 'Error' }, { value: 'warning', label: 'Warning' }, { value: 'info', label: 'Information' }]} />
      </div>
      <SelectField label="Look in" value={v.source} onChange={set('source')} options={o.sources.map((s) => ({ value: s.id, label: s.label }))} />
      {v.source === 'dclog' && (
        <div style={grid}>
          <SelectField label="Domain controller" value={String(v.dc_id)} onChange={(x) => set('dc_id')(Number(x))} options={[{ value: '0', label: 'All Samba DCs with SSH' }, ...o.dcs.map((d) => ({ value: String(d.id), label: d.name }))]} />
          <SelectField label="Log" value={v.log} onChange={set('log')} options={o.logs.map((l) => ({ value: l.id, label: l.label }))} />
        </div>
      )}
      {v.source === 'dclog' && !o.dcs.length && <Info intent="warning">No Samba DC has SSH set up, so there is no log to read yet.</Info>}
      {v.source === 'ad' && !o.service_account && <Info intent="warning">This needs a service account (Settings &gt; Service account).</Info>}
      <TextField label="Contains this text" required value={v.text} onChange={set('text')} hint={`${EXAMPLES[v.source]}. Upper or lower case doesn't matter, and * stands for anything in between`} />
      <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', alignItems: 'center' }}>
        <Checkbox label="Show in the bell" checked={v.bell} onChange={(_, d) => set('bell')(!!d.checked)} />
        <Checkbox label="Send by email" checked={v.email} onChange={(_, d) => set('email')(!!d.checked)} />
        {v.source !== 'dclog' && <Button icon={busy ? <Spinner size="extra-tiny" /> : <SearchRegular />} disabled={busy || !v.text.replace(/[* ]/g, '')} onClick={tryIt}>What would it have caught?</Button>}
      </div>
      <ErrorBar error={error} />
      {tried && (
        <Info intent={tried.count ? 'success' : 'warning'} title={tried.count ? `${tried.count} match${tried.count === 1 ? '' : 'es'}` : 'No matches'}>
          Looked at {tried.checked} entries in {tried.where}.
          {tried.sample.length > 0 && <Mono maxHeight={160}>{tried.sample.join('\n')}</Mono>}
        </Info>
      )}
    </SimpleDialog>
  );
}

export default function AlertsSettings() {
  const q = useAsync(() => api.get<AlertsView>('/api/settings/alerts'), []);
  const [rules, setRules] = useState<Rule[]>([]);
  const [custom, setCustom] = useState<Custom[]>([]);
  const [mail, setMail] = useState<Email | null>(null);
  const [to, setTo] = useState('');
  const [edit, setEdit] = useState<{ i: number; v: Custom } | null>(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState<unknown>(null);
  const { notify } = useUi();
  const o = q.data;
  useEffect(() => { if (o) { setRules(o.rules); setCustom(o.custom); setMail({ ...o.email, password: '' }); setTo(o.email.to.join('\n')); } }, [o]);
  if (q.error) return <ErrorBar error={q.error} />;
  if (!o || !mail) return <Loading />;
  const setM = <K extends keyof Email>(k: K) => (x: Email[K]) => setMail((p) => (p ? { ...p, [k]: x } : p));
  const setR = (id: string, patch: Partial<Rule>) => setRules((p) => p.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  const email = () => ({ ...mail, port: Number(mail.port) || 0, group_minutes: Number(mail.group_minutes) || 10, to: to.split(/[\n,;]/).map((x) => x.trim()).filter(Boolean) });
  const run = async (what: string, fn: () => Promise<void>) => { setBusy(what); setError(null); try { await fn(); } catch (e) { setError(e); } finally { setBusy(''); } };
  const save = () => run('save', async () => {
    q.setData(await api.put<AlertsView>('/api/settings/alerts', { rules: Object.fromEntries(rules.map((r) => [r.id, { bell: r.bell, email: r.email, number: r.number }])), custom, email: email() }));
    notify.success('Alerts saved');
  });
  const test = () => run('test', async () => {
    const r = await api.post<{ to: string[] }>('/api/settings/alerts/test-email', email());
    notify.success('Test email sent', `Check the inbox of ${r.to.join(', ')}`);
  });
  // the usual port follows the kind of encryption, unless another one was typed
  const security = (x: string) => setMail({ ...mail, security: x, port: [25, 465, 587].includes(Number(mail.port)) ? { tls: 465, starttls: 587, none: 25 }[x]! : mail.port });
  const groups = [...new Set(rules.map((r) => r.group))];
  const boxes = (r: { bell: boolean; email: boolean }, set: (p: { bell?: boolean; email?: boolean }) => void, name: string) => (
    <>
      <Checkbox aria-label={`${name}: bell`} checked={r.bell} onChange={(_, d) => set({ bell: !!d.checked })} />
      <Checkbox aria-label={`${name}: email`} checked={r.email} onChange={(_, d) => set({ email: !!d.checked })} />
    </>
  );
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, maxWidth: 860 }}>
      <Text style={muted}>The console keeps watch in the background, also when nobody is signed in. {o.checked ? `Last check: ${fmtTs(o.checked)}.` : 'The first check runs within a minute.'}</Text>
      {!o.service_account && <Info intent="warning" title="No service account">Without one, the console can only see whether your DCs answer, not what happens inside AD: lockouts, group changes and replication. Set it under Settings &gt; Service account.</Info>}
      {o.service_account && o.ad_ok === false && <Info intent="warning" title="AD can't be watched right now">No DC accepted the service account at the last check.</Info>}

      <Card>
        <CardHeader header={<Text weight="semibold">Alerts</Text>} description="Choose what shows up in the bell, and what is also emailed" />
        <div style={cols}><span /><Text size={200} weight="semibold">Bell</Text><Text size={200} weight="semibold">Email</Text></div>
        {groups.map((g) => (
          <div key={g} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <Text weight="semibold" size={200}>{g}</Text>
            {rules.filter((r) => r.group === g).map((r) => (
              <div key={r.id} style={cols}>
                <div>
                  <Text block>{r.label}</Text>
                  {r.hint && <Text block size={200} style={muted}>{r.hint}</Text>}
                  {r.number_label && (
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}><Text size={200}>{r.number_label}</Text>
                      <Input size="small" type="number" style={{ width: 70 }} aria-label={`${r.label}: ${r.number_label}`} value={String(r.number ?? '')} onChange={(_, d) => setR(r.id, { number: Number(d.value) })} /><Text size={200}>times</Text></span>
                  )}
                </div>
                {boxes(r, (p) => setR(r.id, p), r.label)}
              </div>
            ))}
          </div>
        ))}
      </Card>

      <Card>
        <CardHeader header={<Text weight="semibold">Custom alerts</Text>} description="Look for your own text in what happens in this console, in AD, or in a DC's log" />
        {custom.map((c, i) => (
          <div key={c.id || i} style={cols}>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', minWidth: 0 }}>
              <div style={{ flex: 1, minWidth: 0 }}>
                <Text block>{c.name} {!c.enabled && <Badge size="small" appearance="outline">Paused</Badge>}</Text>
                <Text block size={200} style={{ ...muted, overflowWrap: 'anywhere' }}>{o.sources.find((s) => s.id === c.source)?.label}{c.source === 'dclog' ? ` · ${o.logs.find((l) => l.id === c.log)?.label} · ${o.dcs.find((d) => d.id === c.dc_id)?.name || 'all DCs'}` : ''}: “{c.text}”</Text>
              </div>
              <Button size="small" appearance="subtle" onClick={() => setCustom(custom.map((x, j) => (j === i ? { ...x, enabled: !x.enabled } : x)))}>{c.enabled ? 'Pause' : 'Resume'}</Button>
              <Button size="small" appearance="subtle" icon={<EditRegular />} aria-label={`Edit ${c.name}`} onClick={() => setEdit({ i, v: c })} />
              <Button size="small" appearance="subtle" icon={<DeleteRegular />} aria-label={`Delete ${c.name}`} onClick={() => setCustom(custom.filter((_, j) => j !== i))} />
            </div>
            {boxes(c, (p) => setCustom(custom.map((x, j) => (j === i ? { ...x, ...p } : x))), c.name)}
          </div>
        ))}
        <div><Button icon={<AddRegular />} onClick={() => setEdit({ i: -1, v: NEW })}>Add a custom alert</Button></div>
      </Card>

      <Card>
        <CardHeader header={<Text weight="semibold">Email</Text>} description="Sends the alerts ticked under Email" />
        <Switch label="Send alerts by email" checked={mail.enabled} onChange={(_, d) => setM('enabled')(!!d.checked)} />
        <div style={grid}>
          <TextField label="Mail server (SMTP)" value={mail.host} onChange={setM('host')} placeholder="smtp.example.com" />
          <SelectField label="Encryption" value={mail.security} onChange={security} options={[{ value: 'starttls', label: 'STARTTLS (usually port 587)' }, { value: 'tls', label: 'TLS (usually port 465)' }, { value: 'none', label: 'None (port 25, internal relay)' }]} />
          <TextField label="Port" type="number" value={String(mail.port)} onChange={(x) => setM('port')(Number(x))} />
          <TextField label="User name (optional)" value={mail.username} onChange={setM('username')} autoComplete="off" hint="Leave empty if the server doesn't ask for one" />
          <TextField label="Password" type="password" value={mail.password} onChange={setM('password')} autoComplete="new-password" placeholder={mail.has_password ? '•••••••• (saved, leave empty to keep)' : ''} />
          <TextField label="From" value={mail.sender} onChange={setM('sender')} placeholder="adac@example.com" />
        </div>
        <Field label="To" hint="One address per line"><Textarea rows={2} value={to} onChange={(e) => setTo(e.target.value)} placeholder="it@example.com" /></Field>
        <div style={grid}>
          <TextField label="At most one email every (minutes)" type="number" value={String(mail.group_minutes)} onChange={(x) => setM('group_minutes')(Number(x))} hint="The first alert goes out right away; what follows is sent together" />
          <TextField label="Address of this console (optional)" value={mail.console_url} onChange={setM('console_url')} placeholder={window.location.origin} hint="Adds links to the emails" />
        </div>
        <Checkbox label="Also send an email when a problem is resolved" checked={mail.send_resolved} onChange={(_, d) => setM('send_resolved')(!!d.checked)} />
        {mail.security !== 'none' && <Checkbox label="Check the mail server's certificate (root CAs under Certificates count as trusted)" checked={mail.verify_tls} onChange={(_, d) => setM('verify_tls')(!!d.checked)} />}
        <div><Button icon={busy === 'test' ? <Spinner size="extra-tiny" /> : <MailRegular />} disabled={!!busy || !mail.host} onClick={test}>{busy === 'test' ? 'Sending…' : 'Send a test email'}</Button></div>
      </Card>
      <ErrorBar error={error} />
      <div><Button appearance="primary" icon={busy === 'save' ? <Spinner size="extra-tiny" /> : <SaveRegular />} disabled={!!busy} onClick={save}>Save</Button></div>
      {edit && <CustomDialog v={edit.v} o={o} onClose={() => setEdit(null)} onSave={(c) => { setCustom(edit.i < 0 ? [...custom, c] : custom.map((x, j) => (j === edit.i ? c : x))); setEdit(null); }} />}
    </div>
  );
}
