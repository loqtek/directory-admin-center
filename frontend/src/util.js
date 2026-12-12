// Date and time in the browser's time zone, with the zone shown (e.g. "12/11/2026, 4:45 AM EST").
const DT = { year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short' };
const DTS = { ...DT, second: '2-digit' };

export function fmtDateObj(d, seconds = false) {
  return d.toLocaleString(undefined, seconds ? DTS : DT);
}

export function fmtDate(iso, withTime = true, seconds = false) {
  if (!iso) return '';
  const g = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\.\d+)?Z$/.exec(String(iso)); // LDAP generalized time
  const d = g ? new Date(Date.UTC(+g[1], +g[2] - 1, +g[3], +g[4], +g[5], +g[6])) : new Date(iso);
  if (isNaN(d)) return String(iso);
  return withTime ? fmtDateObj(d, seconds) : d.toLocaleDateString();
}

export function fmtTs(ts, seconds = true) {
  return ts ? fmtDateObj(new Date(ts * 1000), seconds) : '';
}

export function splitDn(dn) {
  const out = []; let cur = ''; let esc = false;
  for (const ch of dn || '') {
    if (esc) { cur += ch; esc = false; } else if (ch === '\\') { cur += ch; esc = true; } else if (ch === ',') { out.push(cur.trim()); cur = ''; } else cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

export function rdnValue(rdn) {
  const i = rdn.indexOf('=');
  return (i >= 0 ? rdn.slice(i + 1) : rdn).replace(/\\(.)/g, '$1');
}

export function dnName(dn) {
  const p = splitDn(dn);
  return p.length ? rdnValue(p[0]) : '';
}

export function parentDn(dn) {
  return splitDn(dn).slice(1).join(',');
}

/** CN=John,OU=Staff,DC=corp,DC=com -> corp.com/Staff/John */
export function dnToCanonical(dn) {
  const parts = splitDn(dn);
  const dcs = parts.filter((p) => /^DC=/i.test(p)).map(rdnValue);
  const rest = parts.filter((p) => !/^DC=/i.test(p)).map(rdnValue).reverse();
  return [dcs.join('.'), ...rest].join('/');
}

export function ouPath(dn) {
  const parts = splitDn(dn).filter((p) => !/^DC=/i.test(p)).map(rdnValue).reverse();
  return parts.join(' / ') || '(domain root)';
}

export function first(obj, attr, def = '') {
  if (!obj?.attributes) return def;
  const key = Object.keys(obj.attributes).find((k) => k.toLowerCase() === attr.toLowerCase());
  const v = key ? obj.attributes[key] : undefined;
  return v && v.length ? v[0] : def;
}

export function all(obj, attr) {
  if (!obj?.attributes) return [];
  const key = Object.keys(obj.attributes).find((k) => k.toLowerCase() === attr.toLowerCase());
  return key ? obj.attributes[key] : [];
}

export function valueToString(v) {
  if (v && typeof v === 'object' && '$binary' in v) {
    const bin = atob(v.$binary);
    const hex = Array.from(bin.slice(0, 64)).map((c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join(' ');
    return `<binary ${bin.length} bytes> ${hex}${bin.length > 64 ? ' …' : ''}`;
  }
  return String(v);
}

const FILETIME_ATTRS = ['pwdlastset', 'lastlogon', 'lastlogontimestamp', 'accountexpires', 'lockouttime', 'badpasswordtime',
  'lastlogoff', 'msds-userpasswordexpirytimecomputed', 'ms-mcs-admpwdexpirationtime', 'mslaps-passwordexpirationtime'];

export function prettyValue(attr, v) {
  const a = attr.toLowerCase();
  if (typeof v === 'string') {
    if (FILETIME_ATTRS.includes(a) && /^-?\d+$/.test(v)) {
      const n = BigInt(v);
      if (n === 0n || n === 9223372036854775807n) return `${v} (never / not set)`;
      const ms = Number(n / 10000n) - 11644473600000;
      return `${v} (${fmtDateObj(new Date(ms), true)})`;
    }
    if (/^\d{14}\.0Z$/.test(v)) {
      const d = new Date(Date.UTC(+v.slice(0, 4), +v.slice(4, 6) - 1, +v.slice(6, 8), +v.slice(8, 10), +v.slice(10, 12), +v.slice(12, 14)));
      return `${v} (${fmtDateObj(d, true)})`;
    }
    if (a === 'useraccountcontrol') return `${v} (0x${(+v).toString(16)})`;
  }
  return valueToString(v);
}

export const UAC = {
  ACCOUNTDISABLE: 0x2, LOCKOUT: 0x10, PASSWD_NOTREQD: 0x20, PASSWD_CANT_CHANGE: 0x40,
  ENCRYPTED_TEXT_PWD_ALLOWED: 0x80, NORMAL_ACCOUNT: 0x200, WORKSTATION_TRUST_ACCOUNT: 0x1000,
  SERVER_TRUST_ACCOUNT: 0x2000, DONT_EXPIRE_PASSWORD: 0x10000, SMARTCARD_REQUIRED: 0x40000,
  TRUSTED_FOR_DELEGATION: 0x80000, NOT_DELEGATED: 0x100000, USE_DES_KEY_ONLY: 0x200000,
  DONT_REQ_PREAUTH: 0x400000, TRUSTED_TO_AUTH_FOR_DELEGATION: 0x1000000,
};

export function toCsv(rows, columns) {
  const esc = (s) => {
    const v = s == null ? '' : String(s);
    return /[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
  };
  const head = columns.map((c) => esc(c.label)).join(',');
  const body = rows.map((r) => columns.map((c) => esc(c.csv ? c.csv(r) : r[c.key])).join(',')).join('\n');
  return head + '\n' + body;
}

export function download(filename, text, type = 'text/csv') {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Minimal RFC4180 CSV parser -> array of objects keyed by header row. */
export function parseCsv(text) {
  const rows = []; let row = []; let cur = ''; let inQ = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQ) {
      if (c === '"' && text[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') inQ = false; else cur += c;
    } else if (c === '"') inQ = true;
    else if (c === ',') { row.push(cur); cur = ''; } else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(cur); cur = ''; if (row.some((x) => x !== '')) rows.push(row); row = [];
    } else cur += c;
  }
  row.push(cur); if (row.some((x) => x !== '')) rows.push(row);
  if (!rows.length) return [];
  const header = rows[0].map((h) => h.trim());
  return rows.slice(1).map((r) => Object.fromEntries(header.map((h, i) => [h, (r[i] ?? '').trim()])));
}

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { return false; }
}
