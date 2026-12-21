import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { FluentProvider, webDarkTheme, webLightTheme } from '@fluentui/react-components';
import { api, setCsrf, setUnauthorizedHandler } from './api.ts';
import { Loading, PageErrorBoundary, UiProvider } from './components/common.tsx';
import Shell from './components/Shell.tsx';
import Login from './pages/Login.tsx';
import Home from './pages/Home.tsx';
import ObjectsPage from './pages/ObjectsPage.tsx';
import Explorer from './pages/Explorer.tsx';
import RecycleBin from './pages/RecycleBin.tsx';
import Macros from './pages/Macros.tsx';
import Domain from './pages/Domain.tsx';
import Dns from './pages/Dns.tsx';
import Gpo from './pages/Gpo.tsx';
import DomainControllers from './pages/DomainControllers.tsx';
import Replication from './pages/Replication.tsx';
import SysvolPage from './pages/Sysvol.tsx';
import Snapshots from './pages/Snapshots.tsx';
import DcBackups from './pages/DcBackups.tsx';
import Audit from './pages/Audit.tsx';
import Settings from './pages/Settings.tsx';
import Certificates from './pages/Certificates.tsx';
import Live from './pages/Live.tsx';
import Microsoft from './pages/Microsoft.tsx';
import MailAccountsPage from './pages/MailAccountsPage.tsx';
import FirstRun, { ChangePassword, RequireTotp } from './pages/FirstRun.tsx';
import type { AuthState, Me, Theme, ThemeMode } from './types.ts';

const AuthContext = createContext<AuthState | null>(null);

/** The signed-in user and session helpers. Only used inside the signed-in console, where `me` is set. */
export const useAuth = (): AuthState => {
  const auth = useContext(AuthContext);
  if (!auth) throw new Error('useAuth must be used inside the signed-in console');
  return auth;
};

function useTheme(): Theme {
  const media = window.matchMedia('(prefers-color-scheme: dark)');
  const [mode, setMode] = useState<ThemeMode>(() => (localStorage.getItem('theme') as ThemeMode) || 'system');
  const [systemDark, setSystemDark] = useState(media.matches);
  useEffect(() => {
    const fn = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    media.addEventListener('change', fn);
    return () => media.removeEventListener('change', fn);
  }, [media]);
  const dark = mode === 'dark' || (mode === 'system' && systemDark);
  return { dark, mode, setMode: (m) => { localStorage.setItem('theme', m); setMode(m); } };
}

/** A page that failed is replaced by a message; going to another page clears it. */
function Guarded({ children }: { children: React.ReactNode }) {
  const { pathname } = useLocation();
  return <PageErrorBoundary key={pathname}>{children}</PageErrorBoundary>;
}

export default function App() {
  const theme = useTheme();
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const refresh = useCallback(() => api.get<Me>('/api/auth/me', undefined, { noAuthRedirect: true })
    .then((m) => { setCsrf(m.csrf); setMe(m); return m; })
    .catch(() => setMe(null)), []);
  useEffect(() => {
    setUnauthorizedHandler(() => setMe(null));
    refresh();
  }, [refresh]);

  const logout = async () => {
    try { await api.post('/api/auth/logout'); } catch { /* ignore */ }
    setMe(null);
  };

  return (
    <FluentProvider theme={theme.dark ? webDarkTheme : webLightTheme} style={{ height: '100%' }}>
      <UiProvider>
        {me === undefined ? <Loading label="Starting…" /> : me === null ? (
          <Login onLogin={(m) => { setCsrf(m.csrf); setMe(m); }} />
        ) : (
        <AuthContext.Provider value={{ me, setMe, refresh, logout, theme }}>
          {me.must_change_password ? <ChangePassword /> : me.must_setup_totp ? <RequireTotp /> : me.needs_setup && (me.permissions || []).includes('settings.manage') ? <FirstRun /> : (
            <PageErrorBoundary>
            <Shell>
              <Guarded>
              <Routes>
                <Route path="/" element={<Home />} />
                <Route path="/live" element={<Live />} />
                <Route path="/certificates/*" element={<Certificates />} />
                <Route path="/users" element={<ObjectsPage kind="user" key="user" />} />
                <Route path="/groups" element={<ObjectsPage kind="group" key="group" />} />
                <Route path="/computers" element={<ObjectsPage kind="computer" key="computer" />} />
                <Route path="/contacts" element={<ObjectsPage kind="contact" key="contact" />} />
                <Route path="/ous" element={<ObjectsPage kind="ou" key="ou" />} />
                <Route path="/explorer" element={<Explorer />} />
                <Route path="/recycle-bin" element={<RecycleBin />} />
                <Route path="/macros/*" element={<Macros />} />
                <Route path="/domain/*" element={<Domain />} />
                <Route path="/microsoft" element={<Microsoft />} />
                <Route path="/google" element={<MailAccountsPage p="google" key="google" />} />
                <Route path="/mail" element={<MailAccountsPage p="stalwart" key="stalwart" />} />
                <Route path="/dns" element={<Dns />} />
                <Route path="/gpo" element={<Gpo />} />
                <Route path="/gpo/sysvol" element={<SysvolPage />} />
                <Route path="/backup/snapshots" element={<Snapshots />} />
                <Route path="/backup/dc" element={<DcBackups />} />
                <Route path="/dcs" element={<DomainControllers />} />
                <Route path="/replication/*" element={<Replication />} />
                <Route path="/audit" element={<Audit />} />
                <Route path="/settings/*" element={<Settings />} />
                <Route path="*" element={<Navigate to="/" />} />
              </Routes>
              </Guarded>
            </Shell>
            </PageErrorBoundary>
          )}
        </AuthContext.Provider>
        )}
      </UiProvider>
    </FluentProvider>
  );
}
