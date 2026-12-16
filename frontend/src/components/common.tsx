import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import {
  Button, Checkbox, Combobox, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle,
  Field, Input, MessageBar, MessageBarBody, MessageBarTitle, Option, Spinner, Table, TableBody, TableCell,
  TableHeader, TableHeaderCell, TableRow, Text, Toast, ToastBody, ToastTitle, ToastTrigger, Toaster, Toolbar, ToolbarButton,
  ToolbarDivider, Tag, TagGroup, makeStyles, tokens, useId, useToastController, Tooltip, Badge, Dropdown,
  OverlayDrawer, DrawerHeader, DrawerHeaderTitle, DrawerBody,
} from '@fluentui/react-components';
import type { FieldProps, InputProps, MessageBarIntent } from '@fluentui/react-components';
import {
  ArrowSortDownRegular, ArrowSortUpRegular, DismissRegular, PersonRegular, PeopleRegular, DesktopRegular,
  FolderRegular, ContactCardRegular, DocumentRegular, InfoRegular,
} from '@fluentui/react-icons';
import { useLocation } from 'react-router-dom';
import { api } from '../api.ts';
import { helpFor } from '../help.ts';
import { dnName, ouPath } from '../util.ts';
import type { ApiError, DirObject, OuNode } from '../types.ts';

type Children = { children?: React.ReactNode };

// ------------------------------------------------------------------ layout
const usePageStyles = makeStyles({
  page: { padding: '24px 32px', display: 'flex', flexDirection: 'column', gap: '12px', minWidth: 0 },
  header: { display: 'flex', flexDirection: 'column', gap: '4px' },
  title: { fontSize: '24px', fontWeight: 600, lineHeight: '32px', margin: 0 },
  desc: { color: tokens.colorNeutralForeground3 },
  toolbar: { padding: 0, flexWrap: 'wrap', borderBottom: `1px solid ${tokens.colorNeutralStroke2}`, paddingBottom: '4px' },
});

// "**bold**" -> <b>bold</b>
function richText(t: string) {
  return String(t).split(/(\*\*[^*]+\*\*)/g).map((p, i) => (p.startsWith('**') ? <b key={i}>{p.slice(2, -2)}</b> : <React.Fragment key={i}>{p}</React.Fragment>));
}

export function HelpButton() {
  const loc = useLocation();
  const [open, setOpen] = useState(false);
  const help = helpFor(loc.pathname);
  if (!help) return null;
  return (
    <>
      <Tooltip content="What is this page and what do the settings do?" relationship="label">
        <Button appearance="subtle" icon={<InfoRegular />} onClick={() => setOpen(true)} aria-label="Help for this page" />
      </Tooltip>
      <OverlayDrawer open={open} position="end" size="medium" onOpenChange={(_, d) => setOpen(d.open)}>
        <DrawerHeader>
          <DrawerHeaderTitle action={<Button appearance="subtle" icon={<DismissRegular />} onClick={() => setOpen(false)} />}>{help.title}</DrawerHeaderTitle>
        </DrawerHeader>
        <DrawerBody>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14, paddingBottom: 24 }}>
            <Text>{richText(help.intro)}</Text>
            {help.sections.map(([h, body]) => (
              <div key={h}>
                <Text weight="semibold" block style={{ marginBottom: 4 }}>{h}</Text>
                <Text block style={{ color: tokens.colorNeutralForeground2, lineHeight: '20px' }}>{richText(body)}</Text>
              </div>
            ))}
          </div>
        </DrawerBody>
      </OverlayDrawer>
    </>
  );
}

/** A toolbar command. `false`/`null`/`''` entries are skipped, so `cond && {...}` works; '-' is a divider. */
export interface CommandItem {
  label?: React.ReactNode;
  icon?: React.ReactElement;
  onClick?: () => void;
  disabled?: boolean;
  primary?: boolean;
  /** Render this instead of a button. */
  render?: React.ReactNode;
}
export type Command = CommandItem | '-' | false | null | undefined | 0 | '';

export function Page({ title, description, commands, children, actions }: Children & {
  title: React.ReactNode;
  description?: React.ReactNode;
  commands?: Command[];
  actions?: React.ReactNode;
}) {
  const s = usePageStyles();
  return (
    <div className={s.page}>
      <div className={s.header}>
        <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
          <h1 className={s.title}>{title}</h1>
          <div style={{ flex: 1 }} />
          {actions}
          <HelpButton />
        </div>
        {description && <Text className={s.desc}>{description}</Text>}
      </div>
      {commands && <CommandBar items={commands} />}
      {children}
    </div>
  );
}

export function CommandBar({ items }: { items: Command[] }) {
  const s = usePageStyles();
  return (
    <Toolbar className={s.toolbar} size="medium">
      {items.map((it, i) => {
        if (!it) return null;
        if (it === '-') return <ToolbarDivider key={i} />;
        if (it.render) return <React.Fragment key={i}>{it.render}</React.Fragment>;
        return (
          <ToolbarButton key={i} icon={it.icon} onClick={it.onClick} disabled={it.disabled} appearance={it.primary ? 'primary' : 'subtle'}>
            {it.label}
          </ToolbarButton>
        );
      })}
    </Toolbar>
  );
}

// ------------------------------------------------------------------ async helpers
export interface AsyncState<T> {
  data: T | undefined;
  loading: boolean;
  error: ApiError | null;
  reload: () => Promise<T | undefined>;
  setData: (data: T | undefined) => void;
}

/** Runs `fn` now and whenever `deps` change; the latest call wins. */
export function useAsync<T = any>(fn: () => T | Promise<T>, deps: React.DependencyList = []): AsyncState<T> {
  const [state, setState] = useState<{ data: T | undefined; loading: boolean; error: ApiError | null }>({ data: undefined, loading: true, error: null });
  const counter = useRef(0);
  const run = useCallback(() => {
    const id = ++counter.current;
    setState((s) => ({ ...s, loading: true, error: null }));
    return Promise.resolve()
      .then(fn)
      .then((data) => { if (id === counter.current) setState({ data, loading: false, error: null }); return data; })
      .catch((error: ApiError) => { if (id === counter.current) setState((s) => ({ ...s, loading: false, error })); return undefined; });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => { run(); }, [run]);
  return { ...state, reload: run, setData: (data) => setState((s) => ({ ...s, data })) };
}

export function ErrorBar({ error, title = 'Something went wrong' }: { error?: unknown; title?: string }) {
  if (!error) return null;
  return (
    <MessageBar intent="error" layout="multiline">
      <MessageBarBody><MessageBarTitle>{title}</MessageBarTitle><span style={{ whiteSpace: 'pre-wrap' }}>{errorText(error)}</span></MessageBarBody>
    </MessageBar>
  );
}

/** The message of anything thrown. */
export function errorText(error: unknown): string {
  return (error as Error | null)?.message || String(error);
}

export function Info({ children, intent = 'info', title }: Children & { intent?: MessageBarIntent; title?: React.ReactNode }) {
  return (
    <MessageBar intent={intent} layout="multiline" style={{ flexShrink: 0, minHeight: 'fit-content' }}>
      <MessageBarBody>{title && <MessageBarTitle>{title}</MessageBarTitle>}{children}</MessageBarBody>
    </MessageBar>
  );
}

export function Loading({ label = 'Loading…' }: { label?: string }) {
  return <div style={{ padding: 24 }}><Spinner size="small" label={label} /></div>;
}

// ------------------------------------------------------------------ notifications & confirm
export interface Notify {
  success: (title: React.ReactNode, body?: React.ReactNode) => void;
  error: (err: unknown, title?: React.ReactNode) => void;
  info: (title: React.ReactNode, body?: React.ReactNode) => void;
}

export interface ConfirmOptions {
  title?: React.ReactNode;
  message?: React.ReactNode;
  confirmLabel?: React.ReactNode;
  danger?: boolean;
}

interface UiApi {
  notify: Notify;
  confirm: (opts: ConfirmOptions) => Promise<boolean>;
}

const UiContext = createContext<UiApi | null>(null);

function CloseToast() {
  return <ToastTrigger><Button size="small" appearance="transparent" icon={<DismissRegular />} aria-label="Close" /></ToastTrigger>;
}

export function UiProvider({ children }: Children) {
  const toasterId = useId('toaster');
  const { dispatchToast } = useToastController(toasterId);
  const [confirmState, setConfirmState] = useState<(ConfirmOptions & { resolve: (ok: boolean) => void }) | null>(null);

  const notify = useMemo<Notify>(() => ({
    // every one has an X, so nobody has to wait for it to go away
    success: (title, body) => dispatchToast(<Toast><ToastTitle action={<CloseToast />}>{title}</ToastTitle>{body && <ToastBody>{body}</ToastBody>}</Toast>, { intent: 'success' }),
    error: (err, title = 'Error') => dispatchToast(<Toast><ToastTitle action={<CloseToast />}>{title}</ToastTitle><ToastBody><span style={{ whiteSpace: 'pre-wrap' }}>{errorText(err)}</span></ToastBody></Toast>, { intent: 'error', timeout: 8000 }),
    info: (title, body) => dispatchToast(<Toast><ToastTitle action={<CloseToast />}>{title}</ToastTitle>{body && <ToastBody>{body}</ToastBody>}</Toast>, { intent: 'info' }),
  }), [dispatchToast]);

  const confirm = useCallback((opts: ConfirmOptions) => new Promise<boolean>((resolve) => setConfirmState({ ...opts, resolve })), []);

  return (
    <UiContext.Provider value={{ notify, confirm }}>
      {children}
      <Toaster toasterId={toasterId} position="top-end" />
      {confirmState && (
        <Dialog open onOpenChange={(_, d) => { if (!d.open) { confirmState.resolve(false); setConfirmState(null); } }}>
          <DialogSurface>
            <DialogBody>
              <DialogTitle>{confirmState.title || 'Are you sure?'}</DialogTitle>
              <DialogContent style={{ whiteSpace: 'pre-line' }}>{confirmState.message}</DialogContent>
              <DialogActions>
                <Button appearance="primary" onClick={() => { confirmState.resolve(true); setConfirmState(null); }}
                  style={confirmState.danger ? { background: tokens.colorPaletteRedBackground3 } : undefined}>
                  {confirmState.confirmLabel || 'Confirm'}
                </Button>
                <Button onClick={() => { confirmState.resolve(false); setConfirmState(null); }}>Cancel</Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      )}
    </UiContext.Provider>
  );
}

export const useUi = (): UiApi => {
  const ui = useContext(UiContext);
  if (!ui) throw new Error('useUi must be used inside <UiProvider>');
  return ui;
};

// ------------------------------------------------------------------ data table
const useTableStyles = makeStyles({
  wrap: { overflowX: 'auto', border: `1px solid ${tokens.colorNeutralStroke2}`, borderRadius: tokens.borderRadiusMedium, background: tokens.colorNeutralBackground1 },
  row: { cursor: 'pointer' },
  // Long values (host names, DNs) wrap inside their own column instead of running into the next,
  // and badges stay on one line.
  cell: {
    overflowWrap: 'anywhere', verticalAlign: 'middle',
    '& .fui-Badge': { whiteSpace: 'nowrap', flexShrink: 0 },
    '& .fui-Button': { whiteSpace: 'nowrap', overflowWrap: 'normal', flexShrink: 0 },
  },
  link: { color: tokens.colorBrandForegroundLink, cursor: 'pointer', ':hover': { textDecoration: 'underline' } },
  // No gap: an earlier `gap: 12` had no unit, which Griffel passes through and browsers ignore, so the footer never had one.
  footer: { padding: '8px 12px', display: 'flex', alignItems: 'center', color: tokens.colorNeutralForeground3 },
});

export interface Column<R> {
  key: string;
  label: React.ReactNode;
  /** Cell content; defaults to row[key]. */
  render?: (row: R) => React.ReactNode;
  /** Sort value; defaults to row[key]. */
  sort?: (row: R) => unknown;
  /** CSV export value; defaults to row[key]. */
  csv?: (row: R) => unknown;
  width?: number | string;
  /** Show as a link that opens the row. */
  primary?: boolean;
}

export type RowKey = string | number;

export interface DataTableProps<R, K extends RowKey> {
  columns: Column<R>[];
  rows: R[] | null | undefined;
  /** Row identity; defaults to row.dn. */
  getKey?: (row: R) => K;
  selection?: Set<K>;
  onSelectionChange?: (sel: Set<K>) => void;
  onOpen?: (row: R) => void;
  loading?: boolean;
  empty?: React.ReactNode;
  pageSize?: number;
  compact?: boolean;
}

const cellOf = (row: unknown, key: string): any => (row as Record<string, unknown>)[key];

export function DataTable<R = any, K extends RowKey = string>({ columns, rows, getKey = (r) => cellOf(r, 'dn'), selection, onSelectionChange, onOpen, loading,
  empty = 'No items', pageSize = 200, compact }: DataTableProps<R, K>) {
  const s = useTableStyles();
  const [sort, setSort] = useState<{ key: string | null; dir: number }>({ key: null, dir: 1 });
  const [limit, setLimit] = useState(pageSize);
  useEffect(() => { setLimit(pageSize); }, [rows, pageSize]);
  const sorted = useMemo(() => {
    if (!rows) return [];
    if (!sort.key) return rows;
    const key = sort.key;
    const col = columns.find((c) => c.key === key);
    const val = col?.sort || ((r: R) => cellOf(r, key));
    return [...rows].sort((a, b) => {
      const x = val(a); const y = val(b);
      if (x == null && y == null) return 0; if (x == null) return 1; if (y == null) return -1;
      return (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true, sensitivity: 'base' })) * sort.dir;
    });
  }, [rows, sort, columns]);
  const sel = selection || new Set<K>();
  const visible = sorted.slice(0, limit);
  const allSelected = visible.length > 0 && visible.every((r) => sel.has(getKey(r)));
  const toggle = (key: K) => {
    const n = new Set(sel);
    if (n.has(key)) n.delete(key); else n.add(key);
    onSelectionChange?.(n);
  };
  return (
    <div className={s.wrap}>
      {/* each column gets room; a narrow window scrolls the table sideways instead of squeezing words apart */}
      <Table size={compact ? 'small' : 'medium'} aria-label="table" style={{ minWidth: columns.length * 110 + (onSelectionChange ? 44 : 0) }}>
        <TableHeader>
          <TableRow>
            {onSelectionChange && (
              <TableHeaderCell style={{ width: 44 }}>
                <Checkbox checked={allSelected ? true : sel.size ? 'mixed' : false}
                  onChange={() => onSelectionChange(allSelected ? new Set() : new Set(visible.map(getKey)))} />
              </TableHeaderCell>
            )}
            {columns.map((c) => (
              <TableHeaderCell key={c.key} style={{ width: c.width }} onClick={() => setSort((p) => ({ key: c.key, dir: p.key === c.key ? -p.dir : 1 }))}>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, cursor: 'pointer', fontWeight: 600 }}>
                  {c.label}{sort.key === c.key && (sort.dir > 0 ? <ArrowSortUpRegular /> : <ArrowSortDownRegular />)}
                </span>
              </TableHeaderCell>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {visible.map((r) => {
            const key = getKey(r);
            return (
              <TableRow key={key} className={s.row} aria-selected={sel.has(key)}
                onClick={(e) => { if ((e.target as HTMLElement).closest('input,button,a')) return; if (onSelectionChange) toggle(key); else onOpen?.(r); }}>
                {onSelectionChange && (
                  <TableCell><Checkbox checked={sel.has(key)} onChange={() => toggle(key)} /></TableCell>
                )}
                {columns.map((c) => (
                  <TableCell key={c.key} className={s.cell}>
                    {c.primary && onOpen ? (
                      <span className={s.link} onClick={(e) => { e.stopPropagation(); onOpen(r); }}>{c.render ? c.render(r) : cellOf(r, c.key)}</span>
                    ) : c.render ? c.render(r) : (cellOf(r, c.key) ?? '')}
                  </TableCell>
                ))}
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
      {loading && <Loading />}
      {!loading && rows && rows.length === 0 && <div style={{ padding: 24, color: tokens.colorNeutralForeground3 }}>{empty}</div>}
      {rows && rows.length > 0 && (
        <div className={s.footer}>
          <span>{rows.length} item{rows.length === 1 ? '' : 's'}{sel.size ? ` · ${sel.size} selected` : ''}</span>
          {sorted.length > limit && <Button size="small" appearance="subtle" onClick={() => setLimit(limit + pageSize * 5)}>Show more</Button>}
        </div>
      )}
    </div>
  );
}

/** A failure in a table or list: plain red text, so a long message wraps instead of being cut off like in a badge. */
export function ErrText({ children, style }: Children & { style?: React.CSSProperties }) {
  return <Text size={200} style={{ color: tokens.colorPaletteRedForeground1, overflowWrap: 'anywhere', ...style }}>{children}</Text>;
}

/** Keeps an error in one page from blanking the whole console. */
export class PageErrorBoundary extends React.Component<Children, { error: unknown }> {
  constructor(props: Children) { super(props); this.state = { error: null }; }

  static getDerivedStateFromError(error: unknown) { return { error }; }

  componentDidCatch(error: unknown, info: React.ErrorInfo) { console.error('Page error', error, info?.componentStack); }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div style={{ padding: '24px 32px', display: 'flex', flexDirection: 'column', gap: 12, maxWidth: 760 }}>
        <MessageBar intent="error" layout="multiline">
          <MessageBarBody>
            <MessageBarTitle>This page ran into a problem</MessageBarTitle>
            Nothing was changed by it. Reload the page to try again; if it keeps happening, please report it with this message: {errorText(this.state.error)}
          </MessageBarBody>
        </MessageBar>
        <div><Button appearance="primary" onClick={() => window.location.reload()}>Reload</Button></div>
      </div>
    );
  }
}

export function StatusBadge({ ok, okText = 'Enabled', badText = 'Disabled', warn }: {
  ok?: boolean; okText?: React.ReactNode; badText?: React.ReactNode; warn?: React.ReactNode;
}) {
  if (warn) return <Badge appearance="tint" color="warning">{warn}</Badge>;
  return <Badge appearance="tint" color={ok ? 'success' : 'danger'}>{ok ? okText : badText}</Badge>;
}

// ------------------------------------------------------------------ pickers
const KIND_ICONS: Record<string, React.ReactElement> = {
  user: <PersonRegular />, group: <PeopleRegular />, computer: <DesktopRegular />, ou: <FolderRegular />,
  contact: <ContactCardRegular />, container: <FolderRegular />,
};
export const kindIcon = (k: string | undefined): React.ReactElement => (k && KIND_ICONS[k]) || <DocumentRegular />;

interface PickerBase {
  label?: FieldProps['label'];
  hint?: FieldProps['hint'];
  required?: boolean;
}

type PickerValue =
  | { multiple: true; value: string[] | undefined; onChange: (value: string[]) => void }
  | { multiple?: false; value: string | undefined; onChange: (value: string) => void };

/** Search-as-you-type picker for directory objects. value: array of DNs (multiple) or a DN. */
export function ObjectPicker(props: PickerBase & PickerValue & { types?: string; placeholder?: string }) {
  const { label, types = 'user,group', hint, required, placeholder = 'Search by name…' } = props;
  const [query, setQuery] = useState('');
  const [options, setOptions] = useState<DirObject[]>([]);
  const [loading, setLoading] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout>>();
  useEffect(() => {
    clearTimeout(timer.current);
    if (!query) { setOptions([]); return undefined; }
    timer.current = setTimeout(() => {
      setLoading(true);
      api.get<DirObject[]>('/api/dir/resolve', { q: query, types }).then(setOptions).catch(() => setOptions([])).finally(() => setLoading(false));
    }, 250);
    return () => clearTimeout(timer.current);
  }, [query, types]);
  const values = props.multiple ? (props.value || []) : props.value ? [props.value] : [];
  const select = (dn: string | undefined) => {
    if (!dn) return;
    if (props.multiple) { if (!values.includes(dn)) props.onChange([...values, dn]); } else props.onChange(dn);
    setQuery('');
  };
  const remove = (dn: string) => {
    if (props.multiple) props.onChange(values.filter((v) => v !== dn)); else props.onChange('');
  };
  return (
    <Field label={label} hint={hint} required={required}>
      <Combobox freeform placeholder={!props.multiple && props.value ? dnName(props.value) : placeholder} value={query}
        onChange={(e) => setQuery(e.target.value)}
        onOptionSelect={(_, d) => select(d.optionValue)}>
        {loading && <Option disabled value="" text="">Searching…</Option>}
        {options.map((o) => (
          <Option key={o.dn} value={o.dn} text={o.name}>
            <span style={{ display: 'inline-flex', gap: 8, alignItems: 'center' }}>
              {kindIcon(o.kind)}
              <span>
                <div>{o.displayName || o.name}</div>
                <div style={{ fontSize: 11, color: tokens.colorNeutralForeground3 }}>{o.sAMAccountName || ''} · {ouPath(o.dn.split(',').slice(1).join(','))}</div>
              </span>
            </span>
          </Option>
        ))}
        {!loading && query && options.length === 0 && <Option disabled value="" text="">No matches</Option>}
      </Combobox>
      {values.length > 0 && (
        <TagGroup style={{ marginTop: 6, flexWrap: 'wrap', gap: 4 }} onDismiss={(_, d) => remove(String(d.value))}>
          {values.map((v) => (
            <Tooltip key={v} content={v} relationship="description"><Tag dismissible value={v} size="small">{dnName(v)}</Tag></Tooltip>
          ))}
        </TagGroup>
      )}
    </Field>
  );
}

let ouCache: OuNode[] | null = null;
export function useOuTree(): OuNode[] {
  const [ous, setOus] = useState<OuNode[]>(ouCache || []);
  useEffect(() => {
    if (ouCache) return;
    api.get<OuNode[]>('/api/ous/tree').then((d) => { ouCache = d; setOus(d); }).catch(() => {});
  }, []);
  return ous;
}
export function invalidateOuCache() { ouCache = null; }

/** The domain's sign-in name suffixes: the domain itself first, then any extra UPN suffixes. */
export interface UpnSuffixes {
  domain: string;
  suffixes: string[];
  all: string[];
}

let suffixCache: UpnSuffixes | null = null;
export function useUpnSuffixes(): UpnSuffixes | null {
  const [v, setV] = useState<UpnSuffixes | null>(suffixCache);
  useEffect(() => {
    if (suffixCache) return;
    api.get<UpnSuffixes>('/api/domain/upn-suffixes').then((d) => { suffixCache = d; setV(d); }).catch(() => {});
  }, []);
  return v;
}
export function setUpnSuffixCache(v: UpnSuffixes | null) { suffixCache = v; }

export function OuPicker(props: PickerBase & PickerValue & { restrictTo?: string[] }) {
  const { label = 'Organizational unit', required, hint, restrictTo } = props;
  const ous = useOuTree();
  const [query, setQuery] = useState('');
  const options = useMemo(() => {
    let list = ous;
    if (restrictTo?.length) list = list.filter((o) => restrictTo.includes(o.dn));
    const sorted = [...list].map((o) => ({ ...o, path: o.kind === 'domain' ? `${o.name} (domain root)` : ouPath(o.dn) }))
      .sort((a, b) => (a.kind === 'domain' ? -1 : b.kind === 'domain' ? 1 : a.path.localeCompare(b.path)));
    return query ? sorted.filter((o) => o.path.toLowerCase().includes(query.toLowerCase())) : sorted;
  }, [ous, query, restrictTo]);
  const values = props.multiple ? props.value || [] : [];
  const select = (dn: string | undefined) => {
    if (!dn) return;
    if (props.multiple) { if (!values.includes(dn)) props.onChange([...values, dn]); } else props.onChange(dn);
    setQuery('');
  };
  const single = !props.multiple ? props.value : undefined;
  return (
    <Field label={label} required={required} hint={hint}>
      <Combobox freeform placeholder={single ? (ous.find((o) => o.dn === single)?.kind === 'domain' ? 'Domain root' : ouPath(single)) : 'Select or search…'}
        value={query} onChange={(e) => setQuery(e.target.value)}
        onOptionSelect={(_, d) => select(d.optionValue)}>
        {options.slice(0, 300).map((o) => (
          <Option key={o.dn} value={o.dn} text={o.path}>
            <span style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}>{kindIcon(o.kind === 'ou' ? 'ou' : 'container')}{o.path}</span>
          </Option>
        ))}
      </Combobox>
      {props.multiple && values.length > 0 && (
        <TagGroup style={{ marginTop: 6, flexWrap: 'wrap', gap: 4 }} onDismiss={(_, d) => props.onChange(values.filter((v) => v !== d.value))}>
          {values.map((v) => <Tag key={v} dismissible value={v} size="small">{ouPath(v)}</Tag>)}
        </TagGroup>
      )}
    </Field>
  );
}

// ------------------------------------------------------------------ small form helpers
export type TextFieldProps = Omit<InputProps, 'onChange' | 'value'> & {
  label?: FieldProps['label'];
  value: string | number | null | undefined;
  onChange: (value: string) => void;
  hint?: FieldProps['hint'];
};

export function TextField({ label, value, onChange, type = 'text', required, hint, placeholder, disabled, ...rest }: TextFieldProps) {
  return (
    <Field label={label} required={required} hint={hint}>
      <Input type={type} value={String(value ?? '')} placeholder={placeholder} disabled={disabled} onChange={(e) => onChange(e.target.value)} {...rest} />
    </Field>
  );
}

export interface SelectOption {
  value: string;
  label: string;
}

export function SelectField({ label, value, options, onChange, hint, disabled }: {
  label?: FieldProps['label']; value: string; options: SelectOption[]; onChange: (value: string) => void;
  hint?: FieldProps['hint']; disabled?: boolean;
}) {
  const sel = options.find((o) => o.value === value);
  return (
    <Field label={label} hint={hint}>
      <Dropdown value={sel ? sel.label : ''} selectedOptions={[value]} disabled={disabled} onOptionSelect={(_, d) => { if (d.optionValue !== undefined) onChange(d.optionValue); }}>
        {options.map((o) => <Option key={o.value} value={o.value}>{o.label}</Option>)}
      </Dropdown>
    </Field>
  );
}

/** Label/value rows. Falsy entries are skipped, so `cond && ['Label', value]` works. */
export type KeyValue = [string, React.ReactNode] | false | null | undefined | 0 | '';

export function KeyValues({ items }: { items: KeyValue[] }) {
  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'minmax(140px, max-content) 1fr', gap: '8px 24px', alignItems: 'baseline' }}>
      {items.map((it) => it && (
        <React.Fragment key={it[0]}>
          <Text weight="semibold" size={200} style={{ color: tokens.colorNeutralForeground3 }}>{it[0]}</Text>
          <Text style={{ wordBreak: 'break-word' }}>{it[1] === undefined || it[1] === null || it[1] === '' ? '—' : it[1]}</Text>
        </React.Fragment>
      ))}
    </div>
  );
}

export function SimpleDialog({ open, title, children, onClose, actions, wide }: Children & {
  open?: boolean; title: React.ReactNode; onClose: () => void; actions?: React.ReactNode; wide?: boolean;
}) {
  return (
    <Dialog open={open} onOpenChange={(_, d) => { if (!d.open) onClose(); }}>
      <DialogSurface style={wide ? { maxWidth: 900, width: '90vw' } : undefined}>
        <DialogBody>
          <DialogTitle action={<Button appearance="subtle" icon={<DismissRegular />} onClick={onClose} />}>{title}</DialogTitle>
          <DialogContent style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>{children}</DialogContent>
          {actions && <DialogActions>{actions}</DialogActions>}
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}

export function Section({ title, children, actions }: Children & { title?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <section style={{ display: 'flex', flexDirection: 'column', gap: 10, padding: '16px 0', borderBottom: `1px solid ${tokens.colorNeutralStroke3}` }}>
      {(title || actions) && (
        <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
          <Text weight="semibold" size={400}>{title}</Text><div style={{ flex: 1 }} />{actions}
        </div>
      )}
      {children}
    </section>
  );
}

export function Mono({ children, maxHeight = 400 }: Children & { maxHeight?: number | string }) {
  return (
    <pre style={{ fontFamily: 'Cascadia Code, Consolas, monospace', fontSize: 12, background: tokens.colorNeutralBackground3, padding: 12, borderRadius: 4, overflow: 'auto', maxHeight, whiteSpace: 'pre-wrap', margin: 0 }}>
      {children}
    </pre>
  );
}
