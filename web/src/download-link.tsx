import { useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { currentProfile, download, downloadFile, RequestError } from './api';

export function DownloadLink({
  owner,
  blob,
  name,
  type,
  className,
  children,
}: {
  owner: string;
  blob: string;
  name: string;
  type: string;
  className?: string;
  children: ReactNode;
}) {
  const pending = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  return (
    <span className="download-control">
      <a
        href={download(owner, blob, name, type) + '&profile=' + currentProfile()}
        download={name}
        className={className}
        aria-busy={busy}
        aria-disabled={busy}
        onClick={(event) => {
          event.preventDefault();
          if (pending.current) return;
          pending.current = true;
          setBusy(true);
          setError('');
          void downloadFile(owner, blob, name, type)
            .catch((reason) => {
              setError(
                reason instanceof RequestError
                  ? reason.message
                  : 'The download failed. Please try again.',
              );
            })
            .finally(() => {
              pending.current = false;
              setBusy(false);
            });
        }}
      >
        {children}
      </a>
      {busy && (
        <span className="download-progress" role="status">
          Preparing download…
        </span>
      )}
      {error && (
        <span className="download-error" role="alert">
          {error}
        </span>
      )}
    </span>
  );
}
