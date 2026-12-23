import { Component, useEffect, useRef, useState } from 'react';
import type { ErrorInfo, ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { api, invalidateSession, isCurrentSession, RequestError, sessionVersion } from './api';
import type { User } from './api';
import { Authentication } from './auth';
import { Mail } from './mail';
import { Admin } from './admin';
import { AccountSettings } from './settings';
import { Brand, Icon, Loading, Notice } from './ui';
import './style.css';
import './workspace.css';
import { Organizer } from './organizer';
import { installPreferences } from './preferences';
installPreferences();

interface Status {
  configured: boolean;
  webmail_enabled: boolean;
  hostname: string;
  version: string;
}
const webmailOnly = import.meta.env.MODE === 'webmail';
if (webmailOnly) document.title = 'Webmail · solidMailer';
const managementPortal = !webmailOnly && location.pathname === '/admin/';
const profilePath = managementPortal ? '/api/admin/me' : '/api/me';
const profilePage = managementPortal ? '#admin/profile' : '/#settings';
function currentRoute() {
  const route = location.hash.slice(1) || (managementPortal ? 'admin/overview' : 'mail');
  if (!webmailOnly && !managementPortal && route.startsWith('admin/')) {
    location.replace(`/admin/#${route}`);
  }
  return route;
}
function App() {
  const [brand, setBrand] = useState<{ title?: string; logo?: string; background?: string }>();
  const [status, setStatus] = useState<Status>();
  const [user, setUser] = useState<User | null>();
  const [error, setError] = useState('');
  const [closed, setClosed] = useState(false);
  const [route, setRoute] = useState(currentRoute);
  const [webmailRequired, setWebmailRequired] = useState(false);
  const [managementRequired, setManagementRequired] = useState(false);
  const [toast, setToast] = useState<{ message: string; error: boolean }>();
  const account = useRef<User | null | undefined>(undefined);
  const principal = useRef(0);
  const accountChannel = useRef<BroadcastChannel | null>(null);
  function announceAccountChange() {
    accountChannel.current?.postMessage('changed');
  }
  const view = principal.current;
  const notify = (message: string, error = false) => {
    if (view === principal.current) setToast({ message, error });
  };
  function changeAccount(next: User | null, clearToast = true) {
    invalidateSession();
    principal.current++;
    account.current = next;
    setUser(next);
    setError('');
    setWebmailRequired(false);
    setManagementRequired(false);
    if (clearToast) setToast(undefined);
  }
  function refreshAccount(next: User) {
    if (account.current?.id !== next.id) changeAccount(next);
    else {
      account.current = next;
      setUser(next);
    }
  }
  async function load() {
    const version = sessionVersion();
    setError('');
    try {
      const result = await api<Status>('/api/status');
      if (!isCurrentSession(version)) return;
      setStatus(result);
      if (!result.configured) {
        changeAccount(null);
        return;
      }
      if (!webmailOnly && location.pathname === '/setup') {
        location.replace('/admin/#admin/overview');
        return;
      }
      try {
        const next = await api<User>(profilePath);
        if (isCurrentSession(version)) refreshAccount(next);
      } catch (reason) {
        if (!isCurrentSession(version)) return;
        if (reason instanceof RequestError && reason.status === 401) changeAccount(null);
        else throw reason;
      }
    } catch (reason) {
      if (isCurrentSession(version))
        setError(reason instanceof Error ? reason.message : 'The server is unavailable.');
    }
  }
  useEffect(() => {
    const hash = () => setRoute(currentRoute());
    const expired = (event: Event) => {
      if (isCurrentSession((event as CustomEvent<number>).detail)) changeAccount(null);
    };
    const managementExpired = (event: Event) => {
      if (isCurrentSession((event as CustomEvent<number>).detail)) setManagementRequired(true);
    };
    const webmailExpired = (event: Event) => {
      if (isCurrentSession((event as CustomEvent<number>).detail)) setWebmailRequired(true);
    };
    if ('BroadcastChannel' in window) {
      // The independent administration and mailbox cookies have different lifetimes.
      const channel = new BroadcastChannel('solidmailer:' + profilePath);
      channel.onmessage = () => {
        changeAccount(null);
        void load();
      };
      accountChannel.current = channel;
    }
    const closedPortal = () => {
      changeAccount(null);
      setClosed(true);
    };
    const updateInterfaces = () => void load();
    window.addEventListener('solidmailer:interfaces', updateInterfaces);
    window.addEventListener('solidmailer:panel-closed', closedPortal);
    window.addEventListener('solidmailer:webmail-required', webmailExpired);
    window.addEventListener('hashchange', hash);
    window.addEventListener('solidmailer:unauthorized', expired);
    window.addEventListener('solidmailer:management-required', managementExpired);
    if (webmailOnly)
      void api<{ title: string }>('/api/branding')
        .then((b) => {
          if (b.title) document.title = b.title;
          setBrand(b);
        })
        .catch(() => {});
    if (!managementPortal && location.pathname === '/' && 'serviceWorker' in navigator)
      void navigator.serviceWorker.register('/sw.js').catch(() => {});
    void load();
    const timer = setInterval(() => {
      if (!account.current) return;
      const version = sessionVersion();
      void api<User>(profilePath)
        .then((next) => {
          if (isCurrentSession(version)) refreshAccount(next);
        })
        .catch((reason) => {
          if (isCurrentSession(version) && reason instanceof RequestError && reason.status === 404)
            closedPortal();
        });
    }, 60000);
    return () => {
      window.removeEventListener('solidmailer:webmail-required', webmailExpired);
      window.removeEventListener('solidmailer:interfaces', updateInterfaces);
      window.removeEventListener('solidmailer:panel-closed', closedPortal);
      window.removeEventListener('hashchange', hash);
      window.removeEventListener('solidmailer:unauthorized', expired);
      window.removeEventListener('solidmailer:management-required', managementExpired);
      clearInterval(timer);
      accountChannel.current?.close();
      accountChannel.current = null;
      invalidateSession();
    };
  }, []);
  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(undefined), toast.error ? 20000 : 8000);
    return () => clearTimeout(timer);
  }, [toast]);
  const page = route.split('/')[0];
  const operator =
    !webmailOnly && (user?.role === 'admin' || Boolean(user?.managed_domains?.length));
  const administration = managementPortal;
  if (closed)
    return (
      <main className="boot">
        <Brand />
        <p>Web access changed. You have been signed out.</p>
      </main>
    );
  return (
    <>
      {error ? (
        <div className="boot">
          <Brand />
          <Notice error>{error}</Notice>
          <button
            className="button"
            onClick={() => (webmailRequired ? location.reload() : void load())}
          >
            Reconnect
          </button>
        </div>
      ) : !status || user === undefined ? (
        <div className="boot">
          <Brand />
          <Loading>Connecting to your server…</Loading>
        </div>
      ) : !status.configured || !user ? (
        <Authentication
          setup={!webmailOnly && !status.configured}
          webmailEnabled={status.webmail_enabled}
          brand={brand}
          portal={managementPortal}
          ready={(account) => {
            changeAccount(account);
            announceAccountChange();
            setStatus({ ...status, configured: true });
            const version = sessionVersion();
            void api<Status>('/api/status')
              .then((next) => {
                if (isCurrentSession(version)) setStatus(next);
              })
              .catch(() => undefined);
            location.hash = managementPortal ? 'admin/overview' : 'mail';
          }}
        />
      ) : (
        <div className="workspace" key={principal.current}>
          <aside className="rail">
            <a
              className="rail-brand"
              href={administration ? '/admin/#admin/overview' : '/#mail'}
              aria-label="solidMailer home"
            >
              <img src="/assets/mark.svg" alt="solidMailer" />
            </a>
            <nav aria-label="Workspace">
              {status.webmail_enabled && (
                <a href="/#mail" className={!administration && page === 'mail' ? 'active' : ''}>
                  <Icon name="mail" size={23} />
                  <span>Mail</span>
                </a>
              )}
              {!administration && (
                <>
                  <a href="#calendar" className={page === 'calendar' ? 'active' : ''}>
                    <Icon name="calendar" size={22} />
                    <span>Calendar</span>
                  </a>
                  <a href="#contacts" className={page === 'contacts' ? 'active' : ''}>
                    <Icon name="users" size={22} />
                    <span>Contacts</span>
                  </a>
                  <a href="#files" className={page === 'files' ? 'active' : ''}>
                    <Icon name="file" size={22} />
                    <span>Files</span>
                  </a>
                </>
              )}
              {operator && (
                <a href="/admin/#admin/overview" className={administration ? 'active' : ''}>
                  <Icon name="grid" size={23} />
                  <span>Admin</span>
                </a>
              )}
            </nav>
            <div className="rail-bottom">
              <a
                className={page === 'settings' ? 'avatar active' : 'avatar'}
                href={profilePage}
                title={user.username || user.email}
                aria-label={managementPortal ? 'Administrator profile' : 'Account settings'}
              >
                {(user.display_name || user.username || user.email).slice(0, 1).toUpperCase()}
              </a>
              {!administration && (
                <a href={profilePage} className="rail-settings">
                  Settings
                </a>
              )}
              <button
                className="icon-button"
                aria-label="Sign out"
                onClick={async () => {
                  try {
                    await api(managementPortal ? '/api/admin/logout' : '/api/logout', 'POST');
                    changeAccount(null);
                    announceAccountChange();
                  } catch (reason) {
                    notify(reason instanceof Error ? reason.message : 'Sign out failed.', true);
                  }
                }}
              >
                <Icon name="logout" size={20} />
              </button>
              <small>v{status.version}</small>
            </div>
          </aside>
          <div className="workspace-main">
            <header className="app-header">
              <Brand site={brand} />
              <span className="server-label">
                <span className="status-dot" />
                {webmailOnly ? location.hostname : status.hostname}
              </span>
              <a href={profilePage} className="account-label">
                {user.display_name || user.username || user.email}
              </a>
            </header>
            <main className="app-main">
              {webmailOnly && webmailRequired && (
                <Notice error>
                  Browser access expired. Copy any unsaved text before reloading.{' '}
                  <button className="text-button" onClick={() => location.reload()}>
                    Unlock webmail
                  </button>
                </Notice>
              )}
              {administration && managementRequired && (
                <Notice error>
                  Unlock management access to continue administering your server.{' '}
                  <button className="text-button" onClick={() => location.reload()}>
                    Unlock management access
                  </button>
                </Notice>
              )}
              {!webmailOnly && administration ? (
                <Admin
                  route={route}
                  user={user}
                  updated={refreshAccount}
                  server={user.role === 'admin'}
                  hostname={status.hostname}
                  notify={notify}
                />
              ) : page === 'contacts' || page === 'calendar' || page === 'files' ? (
                <Organizer key={page} kind={page} user={user} notify={notify} />
              ) : page === 'settings' ? (
                <AccountSettings
                  user={user}
                  notify={notify}
                  updated={refreshAccount}
                  switched={(next) => {
                    changeAccount(next);
                    announceAccountChange();
                    location.hash = 'mail';
                  }}
                  signedOut={() => {
                    changeAccount(null, false);
                    announceAccountChange();
                  }}
                />
              ) : (
                <Mail user={user} notify={notify} />
              )}
            </main>
          </div>
        </div>
      )}
      {toast && (
        <div
          className={`toast ${toast.error ? 'toast-error' : ''}`}
          role={toast.error ? 'alert' : 'status'}
        >
          <Icon name={toast.error ? 'shield' : 'check'} size={18} />
          <span>{toast.message}</span>
          <button
            className="icon-button"
            aria-label="Dismiss notification"
            onClick={() => setToast(undefined)}
          >
            <Icon name="x" size={16} />
          </button>
        </div>
      )}
    </>
  );
}
class Boundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  componentDidCatch(_error: Error, _info: ErrorInfo) {
    /* Message and credential data must not be logged. */
  }
  render() {
    return this.state.failed ? (
      <main className="boot">
        <Brand />
        <h1>The panel could not display this page.</h1>
        <p>Your mail remains on the server.</p>
        <button className="button primary" onClick={() => location.reload()}>
          Reload panel
        </button>
      </main>
    ) : (
      this.props.children
    );
  }
}
createRoot(document.getElementById('root')!).render(
  <Boundary>
    <App />
  </Boundary>,
);
