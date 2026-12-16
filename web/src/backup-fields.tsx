import { useState } from 'react';
import { Field, text } from './ui';
import { Fields, NumberField } from './admin-tools';
export interface BackupPolicy {
  schedule: string;
  hour_utc: number;
  retention: number;
  storage?: Record<string, string>;
}
export const backupSettings = (f: FormData) => ({
  schedule: text(f, 'schedule'),
  hour_utc: Number(f.get('hour_utc')),
  retention: Number(f.get('retention')),
  storage: f.has('remote_backup')
    ? {
        endpoint: text(f, 'endpoint'),
        bucket: text(f, 'bucket'),
        region: text(f, 'region'),
        access_key: text(f, 'access_key'),
        secret: String(f.get('secret') || ''),
      }
    : null,
});
export function BackupFields({
  settings: s = { schedule: 'daily', hour_utc: 2, retention: 7 },
}: {
  settings?: BackupPolicy;
}) {
  const [enabled, setRemote] = useState(!!s.storage);
  return (
    <>
      {' '}
      <div className="pair">
        <Field label="Schedule">
          <select name="schedule" defaultValue={s.schedule}>
            <option value="off">Manual</option>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
          </select>
        </Field>
        <NumberField name="hour_utc" label="Hour (UTC)" value={s.hour_utc} max={23} />
      </div>
      <NumberField name="retention" label="Copies to keep" value={s.retention} min={1} max={365} />
      <label className="checkbox">
        <input
          type="checkbox"
          name="remote_backup"
          checked={enabled}
          onChange={(e) => setRemote(e.target.checked)}
        />{' '}
        Also send to S3-compatible storage
      </label>
      {enabled && (
        <>
          <Fields
            names={{
              endpoint: 'HTTPS endpoint',
              bucket: 'Bucket',
              region: 'Region',
              access_key: 'Access key ID',
            }}
            source={s.storage || {}}
          />
          <Field label="Secret key">
            <input
              type="password"
              autoComplete="new-password"
              name="secret"
              required={!s.storage}
            />
          </Field>
          <small>Retention also removes copies from the configured bucket.</small>
        </>
      )}
    </>
  );
}
