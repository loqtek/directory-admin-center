/** Shapes shared across the console. API payloads that only one page uses are typed in that page. */

/** An LDAP entry as the API returns it: attribute names map to lists of values. */
export interface DirEntry {
  dn: string;
  attributes: Record<string, any[]>;
}

/** A directory object in lists and pickers (/api/dir/resolve, list endpoints). */
export interface DirObject {
  dn: string;
  name: string;
  kind: string;
  displayName?: string;
  sAMAccountName?: string;
  mail?: string;
  [key: string]: any;
}

export interface OuNode {
  dn: string;
  name: string;
  kind: 'domain' | 'ou' | 'container' | string;
}

export interface SshConfig {
  enabled: boolean;
  host: string;
  port: number;
  username: string;
  auth: 'password' | 'key';
  password: string;
  private_key: string;
  passphrase: string;
  sudo: boolean;
  /** How the console gets root: 'root', full 'sudo', or the limited 'helper'. Older entries only have sudo. */
  privilege?: 'root' | 'sudo' | 'helper';
  host_key: string;
  has_password?: boolean;
  has_private_key?: boolean;
  has_passphrase?: boolean;
  smb_conf_path: string;
  sysvol_path: string;
  extra_files: string[];
  host_key_reset?: boolean;
}

/** A domain controller as configured in the console (Settings > Domain controllers). */
export interface DcConfig {
  id: number;
  name: string;
  domain: string;
  host: string;
  port: number;
  use_ssl: boolean;
  start_tls: boolean;
  verify_tls: boolean;
  ca_cert: string;
  type: 'samba' | 'windows';
  default: boolean;
  enabled: boolean;
  sysvol_access: 'auto' | 'smb' | 'ssh';
  ssh: SshConfig;
}

/** One row of /api/dcs/health: a configured DC and what its rootDSE says right now. */
export interface DcHealth {
  id: number;
  name: string;
  host: string;
  domain: string;
  type: 'samba' | 'windows';
  default?: boolean;
  enabled?: boolean;
  ssh: boolean;
  ok: boolean;
  error?: string | null;
  latency_ms?: number | null;
  usn?: string | null;
  synchronized?: boolean;
  gc?: boolean;
  dns_host?: string;
  ambiguous?: boolean;
  time?: string | null;
  dc_level?: string | null;
}

/** The signed-in user (/api/auth/me). */
export interface Me {
  username: string;
  display_name: string;
  kind: 'ad' | 'local' | 'oidc' | string;
  role: string;
  dn?: string;
  upn?: string;
  csrf: string;
  dc?: DcConfig;
  permissions: string[];
  must_change_password?: boolean;
  /** Two-step sign-in is required here and this person still has to set it up. */
  must_setup_totp?: boolean;
  /** This person uses two-step sign-in. */
  totp?: boolean;
  needs_setup?: boolean;
  /** A Microsoft 365 tenant is connected and this person may manage its accounts. */
  m365?: boolean;
  /** The connected account providers this person may manage: google, microsoft, stalwart. */
  linked?: string[];
  [key: string]: any;
}

export type ThemeMode = 'light' | 'dark' | 'system';

export interface Theme {
  dark: boolean;
  mode: ThemeMode;
  setMode: (m: ThemeMode) => void;
}

export interface AuthState {
  me: Me;
  setMe: (m: Me | null) => void;
  refresh: () => Promise<Me | void>;
  logout: () => Promise<void>;
  theme: Theme;
}

/** A certificate as the API describes it (pki.describe). */
export interface CertInfo {
  subject: string;
  issuer: string;
  common_name?: string;
  sans?: string[];
  self_signed?: boolean;
  not_before: string;
  not_after: string;
  days_left: number;
  expired?: boolean;
  key: string;
  is_ca?: boolean;
  path_length?: number | null;
  name_constraints?: { permitted: string[]; excluded?: string[] } | null;
  sha256: string;
  sha1: string;
  serial?: string;
  eku?: string[];
}

/** An error thrown by the API client: the server's message, plus the HTTP status. */
export interface ApiError extends Error {
  status?: number;
}
