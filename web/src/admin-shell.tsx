import { createContext, useContext, useEffect, useState } from 'react';
import { api, bytes, type User } from './api';
import { Icon, Modal, Notice, useLoad } from './ui';
import { preference, storePreference } from './preferences';
import type { Domain } from './admin-domains';
const DomainContext = createContext('');
export const useDomain = () => useContext(DomainContext);
const scoped = [
  'domains',
  'users',
  'aliases',
  'forwarders',
  'lists',
  'teams',
  'tracking',
  'queue',
  'audit',
  'logs',
  'quarantine',
  'protection',
  'rules',
  'deliverability',
];
export function Shell({
  visible,
  section,
  route,
  user,
  server,
  url,
  signout,
  children,
}: {
  visible: string[][];
  section: string;
  route: string;
  user: User;
  server: boolean;
  url: string;
  signout: () => void;
  children: React.ReactNode;
}) {
  const [dialog, open] = useState('');
  const [query, search] = useState('');
  const [folded, fold] = useState(preference('navigation') === 'compact');
  const [drawer, show] = useState(false);
  const [hidden, hide] = useState<string[]>([]);
  const [epoch, refresh] = useState(0);
  const routeDomain = section === 'domains' ? route.split('/')[2] : '';
  const [stored, pick] = useState(() => preference('domain:' + user.id));
  const { data, error } = useLoad(
    () => api<Domain[]>('/api/admin/domains'),
    [section, epoch],
    [user.id],
  );
  const selected = data?.find((d) => d.name === (routeDomain || stored));
  const domain = selected?.name || '';
  const current = visible.find(([id]) => id === section)!;
  const groups = Array.from(new Set(visible.map((v) => v[3])));
  function choose(value: string) {
    storePreference('domain:' + user.id, value);
    pick(value);
    open('');
    if (routeDomain) location.hash = 'admin/domains';
  }
  function launch(key: string) {
    search('');
    open(key);
    if (key === 'domains') refresh((n) => n + 1);
  }
  useEffect(() => {
    show(false);
    open('');
    hide((v) => v.filter((g) => g !== current[3]));
    document.title = current[2] + ' · solidMailer Admin';
  }, [route]);
  useEffect(() => {
    if (routeDomain && data?.some((d) => d.name === routeDomain)) {
      storePreference('domain:' + user.id, routeDomain);
      pick(routeDomain);
    }
  }, [route, data]);
  useEffect(() => {
    function keys(e: KeyboardEvent) {
      if (
        (e.metaKey || e.ctrlKey) &&
        e.key.toLowerCase() === 'k' &&
        !document.querySelector('dialog[open]')
      ) {
        e.preventDefault();
        launch('search');
      }
      if (e.key === 'Escape') show(false);
    }
    function sync() {
      refresh((n) => n + 1);
    }
    window.addEventListener('keydown', keys);
    window.addEventListener('solidmailer:domains', sync);
    return () => {
      window.removeEventListener('keydown', keys);
      window.removeEventListener('solidmailer:domains', sync);
    };
  }, []);
  const matches = (value: string) => value.toLowerCase().includes(query.trim().toLowerCase());
  const scope = section === 'overview' || scoped.includes(section);
  return (
    <DomainContext.Provider value={domain}>
      <div
        className={'admin-shell ' + (folded ? 'compact-nav ' : '') + (drawer ? 'drawer-open' : '')}
      >
        <header className="admin-bar">
          <button
            className="icon-button"
            aria-label="Toggle navigation"
            aria-expanded={drawer || (!folded && window.innerWidth > 800)}
            onClick={() => {
              if (window.innerWidth <= 800) show(!drawer);
              else {
                fold(!folded);
                storePreference('navigation', folded ? 'full' : 'compact');
              }
            }}
          >
            <Icon name="settings" />
          </button>
          <a href="#admin/overview" aria-label="Admin" className="admin-logo">
            <img src="/assets/admin.svg" alt="" />
            <span>
              solidMailer <strong>Admin</strong>
            </span>
          </a>
          <button
            className="scope-button"
            onClick={() => launch('domains')}
            aria-label="Switch domain"
          >
            <Icon name="globe" size={16} />
            <span>{domain || 'All domains'}</span>
            <Icon name="chevron" size={13} />
          </button>
          <button
            className="admin-search"
            aria-label="Search administration"
            onClick={() => launch('search')}
          >
            <Icon name="search" size={17} />
            <span>Search</span>
            <kbd>⌘ K</kbd>
          </button>
          <a href="#admin/profile" className="admin-name" aria-label="Administrator profile">
            {user.username || user.email}
          </a>
          <button
            className="admin-avatar"
            aria-label="Profile menu"
            onClick={() => launch('profile')}
          >
            {(user.display_name || user.username || user.email)[0].toUpperCase()}
          </button>
          <button className="icon-button" aria-label="Sign out" onClick={signout}>
            <Icon name="logout" size={18} />
          </button>
        </header>
        {drawer && (
          <button className="nav-scrim" aria-label="Close navigation" onClick={() => show(false)} />
        )}
        <aside className="admin-nav">
          <nav aria-label="Administration">
            {groups.map((group) => (
              <div key={group}>
                <button
                  className="group-toggle"
                  aria-expanded={!hidden.includes(group)}
                  onClick={() =>
                    hide(
                      hidden.includes(group)
                        ? hidden.filter((g) => g !== group)
                        : [...hidden, group],
                    )
                  }
                >
                  {group}
                  <Icon name="chevron" size={13} />
                </button>
                {visible
                  .filter((item) => item[3] === group && (!hidden.includes(group) || folded))
                  .map(([id, icon, label]) => (
                    <a
                      href={'#admin/' + id}
                      key={id}
                      onClick={() => show(false)}
                      title={label}
                      aria-label={label}
                      aria-current={section === id ? 'page' : undefined}
                    >
                      <Icon name={icon} size={17} />
                      <span>{label}</span>
                    </a>
                  ))}
              </div>
            ))}
          </nav>
        </aside>
        <div className="section-content" key={route + domain}>
          <div className="crumbs">
            {current[3] !== current[2] && (
              <>
                <span>{current[3]}</span>
                <Icon name="chevron" size={12} />
              </>
            )}
            <span>{current[2]}</span>
            <strong>{scope ? domain || 'All domains' : 'Server-wide'}</strong>
          </div>
          {error && <Notice error>{error}</Notice>}
          {selected && section === 'overview' && (
            <section className="card inline-actions">
              <b>{domain}</b>
              {selected.mailboxes} mailboxes · {bytes(selected.used_bytes)} /{' '}
              {bytes(selected.quota_bytes)}
              <a href="#admin/users">View mailboxes</a>
            </section>
          )}
          {(data || error) && children}
        </div>
      </div>
      {dialog === 'profile' && (
        <Modal title="Administrator profile" close={() => open('')}>
          <a className="profile-row" href="#admin/profile" onClick={() => open('')}>
            <Icon name="users" />
            My profile
          </a>
          {url && (
            <a href={url} target="_blank" rel="noopener noreferrer" className="profile-row">
              <Icon name="mail" />
              Open Webmail ↗
            </a>
          )}
          <select
            aria-label="Admin theme"
            defaultValue={preference('theme', 'system')}
            onChange={(e) => storePreference('theme', e.target.value)}
          >
            <option value="system">System theme</option>
            <option value="light">Light</option>
            <option value="dark">Dark</option>
          </select>
        </Modal>
      )}
      {dialog && dialog !== 'profile' && (
        <Modal
          title={dialog === 'domains' ? 'Switch domain' : 'Search administration'}
          close={() => open('')}
        >
          <input
            type="search"
            autoFocus
            aria-label="Find pages or domains"
            placeholder="Search"
            value={query}
            onChange={(e) => search(e.target.value)}
          />
          {dialog === 'search' &&
            visible
              .filter((v) => matches(v[2] + ' ' + v[3]))
              .map(([id, icon, label, group]) => (
                <a className="profile-row" key={id} href={'#admin/' + id} onClick={() => open('')}>
                  <Icon name={icon} />
                  {label}
                  <small>{group}</small>
                </a>
              ))}
          <button className="profile-row" onClick={() => choose('')}>
            All domains<b>{data?.length}</b>
          </button>
          {data
            ?.filter((d) => matches(d.name))
            .map((d) => (
              <button key={d.name} className="profile-row" onClick={() => choose(d.name)}>
                {d.name}
                <small>{d.mailboxes} mailboxes</small>
              </button>
            ))}
          {server && (
            <button
              className="button primary"
              onClick={() => {
                choose('');
                location.hash = 'admin/domains//new';
              }}
            >
              <Icon name="plus" />
              Add domain
            </button>
          )}
        </Modal>
      )}
    </DomainContext.Provider>
  );
}
