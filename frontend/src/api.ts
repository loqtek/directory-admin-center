import type { ApiError } from './types.ts';

let csrf = '';
let onUnauthorized: () => void = () => {};

export function setCsrf(token: string | undefined) { csrf = token || ''; }
export function setUnauthorizedHandler(fn: () => void) { onUnauthorized = fn; }

export interface RequestOptions {
  /** Automatic refresh: doesn't count as activity for the idle timeout. */
  background?: boolean;
  /** Don't sign the user out on 401 (used to probe the session). */
  noAuthRedirect?: boolean;
}

type Params = Record<string, string | number | boolean | null | undefined>;

function apiError(message: string, status: number): ApiError {
  const err: ApiError = new Error(message);
  err.status = status;
  return err;
}

function detailOf(j: any): string | undefined {
  if (!j || j.detail === undefined) return undefined;
  return typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail);
}

// API payloads default to `any`: each page states the shape it relies on where it matters.
async function request<T = any>(method: string, url: string, body?: unknown, opts: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET') headers['X-CSRF-Token'] = csrf;
  if (opts.background) headers['X-Background'] = '1';
  const res = await fetch(url, {
    method, headers, credentials: 'same-origin',
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401 && !opts.noAuthRedirect) {
    onUnauthorized();
  }
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      msg = detailOf(await res.json()) || msg;
    } catch { /* ignore */ }
    throw apiError(msg, res.status);
  }
  const ct = res.headers.get('content-type') || '';
  return (ct.includes('application/json') ? res.json() : res.text()) as Promise<T>;
}

const q = (params?: Params): string => {
  const s = new URLSearchParams();
  Object.entries(params || {}).forEach(([k, v]) => { if (v !== undefined && v !== null && v !== '') s.set(k, String(v)); });
  const str = s.toString();
  return str ? `?${str}` : '';
};

/** Upload a file as the raw request body (no base64), with progress (0..1). Resolves to the JSON reply. */
function upload<T = any>(url: string, file: Blob, onProgress?: (fraction: number) => void): Promise<T> {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open('POST', url);
    x.setRequestHeader('X-CSRF-Token', csrf);
    x.setRequestHeader('Content-Type', 'application/octet-stream');
    x.upload.onprogress = (e) => { if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total); };
    x.onload = () => {
      let j: any = null;
      try { j = JSON.parse(x.responseText); } catch { /* not JSON */ }
      if (x.status >= 200 && x.status < 300) resolve(j);
      else reject(apiError(detailOf(j) || `${x.status} ${x.statusText}`, x.status));
    };
    x.onerror = () => reject(new Error('Upload failed (network error)'));
    x.send(file);
  });
}

export const api = {
  upload,
  get: <T = any>(url: string, params?: Params, opts?: RequestOptions) => request<T>('GET', url + q(params), undefined, opts),
  post: <T = any>(url: string, body?: unknown, opts?: RequestOptions) => request<T>('POST', url, body ?? {}, opts),
  put: <T = any>(url: string, body?: unknown) => request<T>('PUT', url, body ?? {}),
  patch: <T = any>(url: string, body?: unknown) => request<T>('PATCH', url, body ?? {}),
  del: <T = any>(url: string, params?: Params) => request<T>('DELETE', url + q(params)),
  q,
};
