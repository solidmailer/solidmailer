import { cloneElement, isValidElement, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { DependencyList, FormEvent, ReactNode } from 'react';

const paths: Record<string, string> = {
  mail: 'M3 5h18v14H3z M3 6l9 7 9-7',
  inbox: 'M3 13 6 4h12l3 9v7H3z M3 13h5l2 3h4l2-3h5',
  send: 'm3 3 19 9-19 9 4-9z M7 12h15',
  archive: 'M3 3h18v4H3z M5 7v14h14V7 M10 11h4',
  trash: 'M3 6h18 M9 6V3h6v3 M5 6l1 15h12l1-15 M10 10v7 M14 10v7',
  star: 'm12 3 3 6 7 1-5 5 1 7-6-3-6 3 1-7-5-5 7-1z',
  settings: 'M4 6h16 M4 12h16 M4 18h16 M8 3v6 M16 9v6 M10 15v6',
  grid: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  users:
    'M9 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8 M2 21v-2a7 7 0 0 1 14 0v2 M17 4a4 4 0 0 1 0 8 M19 15a5 5 0 0 1 3 5',
  globe: 'M21 12a9 9 0 1 0-18 0 9 9 0 0 0 18 0 M3 12h18 M12 3c5 5 5 13 0 18-5-5-5-13 0-18',
  link: 'M10 14 14 10 M8 16l-1 1a4 4 0 0 1-6-6l4-4a4 4 0 0 1 6 0 M16 8l1-1a4 4 0 0 1 6 6l-4 4a4 4 0 0 1-6 0',
  shield: 'm12 2 9 4v6c0 5-9 10-9 10S3 17 3 12V6z m-4 10 3 3 5-6',
  search: 'M17 10a7 7 0 1 0-14 0 7 7 0 0 0 14 0 m-2 5 6 6',
  plus: 'M12 5v14 M5 12h14',
  x: 'm6 6 12 12 M18 6 6 18',
  refresh: 'M20 5v6h-6 M4 19v-6h6 M5 8a8 8 0 0 1 15 3 M4 13a8 8 0 0 0 15 3',
  arrow: 'M20 12H4 m6-6-6 6 6 6',
  chevron: 'm9 6 6 6-6 6',
  check: 'm4 12 5 5 11-11',
  paperclip:
    'm9 8 6-6a5 5 0 0 1 7 7L10 21a7 7 0 0 1-10-10L12 0 M6 13l9-9a2 2 0 0 1 3 3L9 16a2 2 0 0 1-3-3',
  draft: 'M14 3H4v18h16V9z M14 3v6h6 M8 13h8 M8 17h5',
  lock: 'M5 10h14v11H5z M8 10V6a4 4 0 0 1 8 0v4',
  logout: 'M10 3H3v18h7 M10 12h12 m-5-5 5 5-5 5',
  calendar: 'M3 5h18v16H3z M3 10h18 M7 2v6 M17 2v6 M7 14h3 M14 14h3',
  file: 'M14 2H4v20h16V8z M14 2v6h6',
  more: 'M5 12h1 M11 12h1 M17 12h1',
};
export function Icon({ name, size = 20 }: { name: string; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={paths[name] || paths.mail} />
    </svg>
  );
}
export function Brand({ site }: { site?: { title?: string; logo?: string } } = {}) {
  return (
    <span className="brand">
      <img src={site?.logo || '/assets/mark.svg'} alt="" />
      {site?.title || (
        <>
          solid<span>Mailer</span>
        </>
      )}
    </span>
  );
}
export function Notice({ children, error = false }: { children: ReactNode; error?: boolean }) {
  return (
    <div className={`notice ${error ? 'notice-error' : ''}`} role={error ? 'alert' : 'status'}>
      {children}
    </div>
  );
}
export function Empty({
  icon = 'inbox',
  title,
  children,
}: {
  icon?: string;
  title: string;
  children?: ReactNode;
}) {
  return (
    <div className="empty">
      <div className="empty-icon">
        <Icon name={icon} size={30} />
      </div>
      <h3>{title}</h3>
      {children && <p>{children}</p>}
    </div>
  );
}
export function Loading({ children = 'Loading…' }: { children?: ReactNode }) {
  return (
    <div className="loading" role="status">
      <span className="spinner" />
      {children}
    </div>
  );
}
export function Field({
  label,
  help,
  children,
}: {
  label: string;
  help?: string;
  children: ReactNode;
}) {
  const id = useId();
  const field = isValidElement<{ id?: string; 'aria-describedby'?: string }>(children)
    ? cloneElement(children, { id, 'aria-describedby': help ? `${id}-help` : undefined })
    : children;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {field}
      {help && <small id={`${id}-help`}>{help}</small>}
    </div>
  );
}
export function Modal({
  title,
  children,
  close,
  wide = false,
}: {
  title: string;
  children: ReactNode;
  close: () => void;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog
      className={wide ? 'modal modal-wide' : 'modal'}
      ref={ref}
      onCancel={(event) => {
        event.preventDefault();
        close();
      }}
      aria-label={title}
    >
      <div className="modal-head">
        <h2>{title}</h2>
        <button className="icon-button" onClick={close} aria-label="Close dialog">
          <Icon name="x" />
        </button>
      </div>
      {children}
    </dialog>
  );
}
export function useLoad<T>(
  load: () => Promise<T>,
  dependencies: DependencyList,
  retainDependencies?: DependencyList,
) {
  const token = useMemo(() => ({}), dependencies);
  const identity = useMemo(() => ({}), retainDependencies ?? dependencies);
  const [result, setResult] = useState<{
    token: object;
    identity: object;
    cache?: { value: T };
    error: string;
    loading: boolean;
  }>({ token, identity, error: '', loading: true });
  useEffect(() => {
    let active = true;
    setResult((previous) => {
      const cache =
        retainDependencies !== undefined && previous.identity === identity
          ? previous.cache
          : undefined;
      return { token, identity, cache, error: '', loading: !cache };
    });
    load()
      .then((data) => {
        if (active)
          setResult({ token, identity, cache: { value: data }, error: '', loading: false });
      })
      .catch((reason) => {
        if (active)
          setResult((previous) => ({
            token,
            identity,
            cache:
              retainDependencies !== undefined && previous.identity === identity
                ? previous.cache
                : undefined,
            error: reason instanceof Error ? reason.message : 'The request failed.',
            loading: false,
          }));
      });
    return () => {
      active = false;
    };
  }, dependencies);
  if (result.token === token)
    return { data: result.cache?.value, error: result.error, loading: result.loading };
  const cache =
    retainDependencies !== undefined && result.identity === identity ? result.cache : undefined;
  return { data: cache?.value, error: '', loading: !cache };
}
export function ActionForm({
  action,
  children,
  submit = 'Save',
  currentStepOnly = false,
  done,
}: {
  action: (data: FormData) => Promise<void>;
  children: ReactNode;
  submit?: string;
  currentStepOnly?: boolean;
  done?: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (currentStepOnly) {
      // Keep other steps mounted so Back preserves input. Hidden fields cannot
      // display a native validation error until the user returns to that step.
      for (const field of event.currentTarget.querySelectorAll<
        HTMLInputElement | HTMLSelectElement
      >('input,select')) {
        if (!field.closest('[hidden]') && !field.reportValidity()) return;
      }
    }
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setError('');
    try {
      await action(data);
      done?.();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'The operation failed.');
    } finally {
      setBusy(false);
    }
  }
  return (
    <form noValidate={currentStepOnly} onSubmit={send} className="form">
      <fieldset disabled={busy}>{children}</fieldset>
      {error && <Notice error>{error}</Notice>}
      <div className="form-actions">
        <button className="button primary" type="submit" disabled={busy}>
          {busy && <span className="spinner" />}
          {busy ? 'Working…' : submit}
        </button>
      </div>
    </form>
  );
}
export function text(data: FormData, key: string): string {
  return String(data.get(key) || '').trim();
}
export function textLabel<T extends string>(value: T): T {
  return value;
}
