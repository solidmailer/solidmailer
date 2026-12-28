import { currentProfile } from './api';
function preferenceKey(key: string) {
  const prefix = location.pathname === '/admin/' ? 'admin:' : currentProfile() + ':';
  return 'solidmailer:' + prefix + key;
}
export function preference(key: string, fallback = '') {
  try {
    return localStorage.getItem(preferenceKey(key)) ?? fallback;
  } catch {
    return fallback;
  }
}
export function storePreference(key: string, value: string) {
  try {
    localStorage.setItem(preferenceKey(key), value);
  } catch {
    return false;
  }
  if (key === 'theme') applyTheme();
  return true;
}
export function applyTheme() {
  const mode = preference('theme', 'system');
  document.documentElement.dataset.theme =
    mode === 'system'
      ? window.matchMedia('(prefers-color-scheme: dark)').matches
        ? 'dark'
        : 'light'
      : mode;
}
export function installPreferences() {
  applyTheme();
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme);
  window.addEventListener('storage', applyTheme);
}
export function localDate(value?: string | null) {
  if (!value) return '';
  const d = new Date(value);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
export function iso(value: string) {
  return value ? new Date(value).toISOString() : null;
}
