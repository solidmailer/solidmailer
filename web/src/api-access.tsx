import { useState } from 'react';
import { Field, text } from './ui';

export function basicSettings(data: FormData) {
  return data.has('api_basic')
    ? {
        username: text(data, 'api_username'),
        password: String(data.get('api_password') || '') || undefined,
      }
    : null;
}

export function BasicFields({ username = '' }: { username?: string }) {
  const [basic, setBasic] = useState(Boolean(username));
  return (
    <>
      <label className="checkbox api-choice">
        <input
          type="checkbox"
          name="api_basic"
          checked={basic}
          onChange={(e) => setBasic(e.target.checked)}
        />
        Also require Basic Auth
      </label>
      {basic && (
        <div className="form-grid">
          <Field label="API username">
            <input
              name="api_username"
              defaultValue={username}
              required
              autoComplete="off"
              maxLength={128}
              pattern="[A-Za-z0-9._\-]{1,128}"
            />
          </Field>
          <Field
            label={username ? 'New API password (optional)' : 'API password'}
            help="At least 12 characters."
          >
            <input
              name="api_password"
              type="password"
              autoComplete="new-password"
              minLength={12}
              maxLength={1024}
              required={!username}
            />
          </Field>
        </div>
      )}
    </>
  );
}

export function SetupApi() {
  const [enabled, setEnabled] = useState(false);
  return (
    <>
      <label className="checkbox api-choice">
        <input
          type="checkbox"
          name="api_enabled"
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        Enable API access
      </label>
      {enabled && (
        <>
          <p className="hint">
            Create a key and set access limits in Administration → API after setup.
          </p>
          <BasicFields />
        </>
      )}
    </>
  );
}
