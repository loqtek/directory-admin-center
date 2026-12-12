import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { FluentProvider, webDarkTheme, webLightTheme } from '@fluentui/react-components';
import { api, setCsrf, setUnauthorizedHandler } from './api.js';
import { Loading, PageErrorBoundary, UiProvider } from './components/common.jsx';
import Shell from './components/Shell.jsx';
import Login from './pages/Login.jsx';
import Home from './pages/Home.jsx';
import ObjectsPage from './pages/ObjectsPage.jsx';
import Explorer from './pages/Explorer.jsx';
import RecycleBin from './pages/RecycleBin.jsx';
import Macros from './pages/Macros.jsx';
import Domain from './pages/Domain.jsx';
import Dns from './pages/Dns.jsx';
import Gpo from './pages/Gpo.jsx';
import DomainControllers from './pages/DomainControllers.jsx';
import Replication from './pages/Replication.jsx';
import SysvolPage from './pages/Sysvol.jsx';
import Snapshots from './pages/Snapshots.jsx';
import DcBackups from './pages/DcBackups.jsx';
import Audit from './pages/Audit.jsx';
import Settings from './pages/Settings.jsx';
import Certificates from './pages/Certificates.jsx';
import Live from './pages/Live.jsx';
import FirstRun, { ChangePassword } from './pages/FirstRun.jsx';

const AuthContext = createContext(null);
export const useAuth = () => useContext(AuthContext);

function useTheme() {
  const media = window.matchMedia('(prefers-color-scheme: dark)');
  const [mode, setMode] = useState(() => localStorage.getItem('theme') || 'system');
  const [systemDark, setSystemDark] = useState(media.matches);
  useEffect(() => {
    const fn = (e) => setSystemDark(e.matches);
    media.addEventListener('change', fn);
    return () => media.removeEventListener('change', fn);
  }, [media]);
  const dark = mode === 'dark' || (mode === 'system' && systemDark);
  return { dark, mode, setMode: (m) => { localStorage.setItem('theme', m); setMode(m); } };
}

/** A page that failed is replaced by a message; going to another page clears it. */
function Guarded({ children }) {
  const { pathname } = useLocation();
  return <PageErrorBoundary key={pathname}>{children}</PageErrorBoundary>;
}

export default function App() {
  const theme = useTheme();
  const [me, setMe] = useState(undefined);
  const refresh = useCallback(() => api.get('/api/auth/me', undefined, { noAuthRedirect: true })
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
        <AuthContext.Provider value={{ me, setMe, refresh, logout, theme }}>
          {me === undefined ? <Loading label="Starting…" /> : me === null ? (
            <Login onLogin={(m) => { setCsrf(m.csrf); setMe(m); }} />
          ) : me.must_change_password ? <ChangePassword /> : me.needs_setup && (me.permissions || []).includes('settings.manage') ? <FirstRun /> : (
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
      </UiProvider>
    </FluentProvider>
  );
}
