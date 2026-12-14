import { useState } from 'react';
import { api } from './api';
import { ActionForm, Field, Loading, Notice, useLoad } from './ui';

interface AccessStatus {
  enabled: boolean;
  username: string;
}

export function ManagementAccess({ saved }: { saved: () => void }) {
  const status = useLoad(() => api<AccessStatus>('/api/admin/management-access'), []);
  return (
    <section className="card">
      <h2>Management access</h2>
      <p>
        Add a separate browser password to the administration portal and its API. You must still
        sign in with an administrator account afterward.
      </p>
      <p>
        Management portal: <a href="/admin/">/admin/</a>
      </p>
      {status.error && <Notice error>{status.error}</Notice>}
      {status.loading ? (
        <Loading />
      ) : (
        status.data && <AccessForm initial={status.data} saved={saved} />
      )}
    </section>
  );
}

function AccessForm({ initial, saved }: { initial: AccessStatus; saved: () => void }) {
  const [current, setCurrent] = useState(initial);
  const [enabled, setEnabled] = useState(initial.enabled);
  const [username, setUsername] = useState(initial.username);
  const [password, setPassword] = useState('');
  return (
    <ActionForm
      action={async () => {
        const status = await api<AccessStatus>('/api/admin/management-access', 'PUT', {
          enabled,
          username,
          password: password || undefined,
        });
        setCurrent(status);
        setPassword('');
      }}
      done={saved}
      submit="Save management access"
    >
      <label className="checkbox">
        <input
          type="checkbox"
          checked={enabled}
          onChange={(event) => setEnabled(event.target.checked)}
        />
        Require an extra management password
      </label>
      {enabled && (
        <div className="form-grid">
          <Field label="Management username">
            <input
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              autoComplete="off"
              pattern="[A-Za-z0-9._\-]{1,128}"
              maxLength={128}
              required
            />
          </Field>
          <Field
            label={current.enabled ? 'New management password (optional)' : 'Management password'}
          >
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="new-password"
              minLength={12}
              maxLength={1024}
              required={!current.enabled}
            />
          </Field>
        </div>
      )}
      <p className="hint">
        Applies to administration on every HTTPS listener. Changing these settings revokes existing
        management access on other browsers. A new password must contain at least 12 characters.
      </p>
      <p className="hint">If you lose this password, disable the gate locally on your server:</p>
      <pre className="command">sudo solidmailer management-access disable</pre>
    </ActionForm>
  );
}
