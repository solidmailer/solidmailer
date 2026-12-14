import { useState } from 'react';
import { api } from './api';
import type { User } from './api';
import type { Domain } from './admin-domains';
import { ActionForm, Field, Loading, Notice, text, useLoad } from './ui';

export type Alias = {
  address: string;
  owner_id: string;
  email: string;
  receive: boolean;
  send_as: boolean;
  expires_at: string | null;
  editable: boolean;
};
export type Forwarder = {
  address: string;
  owner_id: string;
  standalone: boolean;
  keep_copy: boolean;
  targets: { destination: string; verified: boolean; internal: boolean; expired: boolean }[];
};
export type DirectoryData = {
  domains: Domain[];
  users: User[];
  aliases: Alias[];
  forwarders: Forwarder[];
};
export type FormProps = {
  data: DirectoryData;
  domain?: Domain;
  user?: User;
  server: boolean;
  done: () => void;
};
export const admin = '/api/admin/';
export const userPath = (u: User) => admin + 'users/' + u.id;
function address(form: FormData) {
  const local = text(form, 'local');
  const domain = text(form, 'domain');
  if (local.includes('@')) {
    if (!local.toLowerCase().endsWith('@' + domain)) throw new Error('Choose the matching domain.');
    return local;
  }
  return local + '@' + domain;
}
export function localTime(iso?: string | null) {
  if (!iso) return '';
  const date = new Date(iso);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
export function timestamp(form: FormData, key: string) {
  const input = text(form, key);
  return input ? new Date(input).toISOString() : null;
}
function AddressFields({
  label,
  data,
  domain,
}: {
  label: string;
  data: DirectoryData;
  domain?: Domain;
}) {
  const [selected, setSelected] = useState(domain?.name || data.domains[0]?.name);
  return (
    <div className="address-fields">
      <Field label={label}>
        <input
          name="local"
          autoFocus
          autoComplete="off"
          required
          placeholder="info"
          onChange={(event) => {
            const pasted = event.target.value.split('@')[1]?.toLowerCase();
            if (!domain && data.domains.some((d) => d.name === pasted)) setSelected(pasted);
          }}
        />
      </Field>
      <Field label="Mail domain">
        <select
          name="domain"
          value={selected}
          required
          onChange={(e) => setSelected(e.target.value)}
        >
          {(domain ? [domain] : data.domains)
            .filter((d) => d.active)
            .map((d) => (
              <option key={d.name} value={d.name}>
                @{d.name}
              </option>
            ))}
        </select>
      </Field>
    </div>
  );
}
export function AccountForm({ data, domain, user, server, done }: FormProps) {
  return (
    <ActionForm
      action={async (form) => {
        const options = {
          display_name: text(form, 'display_name'),
          role: text(form, 'role') || 'user',
          quota_bytes: Math.round(Number(form.get('quota')) * 1024 ** 3),
        };
        if (user) await api(userPath(user), 'PUT', { ...options, active: form.has('active') });
        else
          await api(admin + 'users', 'POST', {
            ...options,
            email: address(form),
            password: String(form.get('password')),
          });
      }}
      done={done}
    >
      {!user && <AddressFields label="Email address" domain={domain} data={data} />}
      <Field label="Display name">
        <input name="display_name" required defaultValue={user?.display_name} maxLength={256} />
      </Field>
      {server && (
        <Field label="Role" help="Assign domain administrators in the domain's Administrators tab.">
          <select name="role" defaultValue={user?.role || 'user'}>
            <option value="user">User</option>
            <option value="admin">Server administrator</option>
          </select>
        </Field>
      )}
      <Field
        label="Storage limit (GiB)"
        help={user ? 'Includes mail, files and pending outbound mail.' : undefined}
      >
        <input
          name="quota"
          type="number"
          step="any"
          min={0.0000000009}
          max="100000"
          required
          defaultValue={user ? user.quota_bytes / 1024 ** 3 : 1}
        />
      </Field>
      {user ? (
        <label className="checkbox">
          <input type="checkbox" name="active" defaultChecked={user.active} />
          Account can sign in and receive mail
        </label>
      ) : (
        <Field label="Initial password" help="Use at least 12 characters.">
          <input
            type="password"
            autoComplete="new-password"
            name="password"
            required
            minLength={12}
            maxLength={1024}
          />
        </Field>
      )}
    </ActionForm>
  );
}
export function AliasForm({ data, user, domain, done, alias }: FormProps & { alias?: Alias }) {
  return (
    <ActionForm
      done={done}
      action={async (form) => {
        const options = {
          owner_id: text(form, 'owner'),
          receive: form.has('receive'),
          send_as: form.has('send_as'),
          expires_at: timestamp(form, 'expires'),
        };
        if (alias)
          await api(admin + 'aliases/' + encodeURIComponent(alias.address), 'PUT', options);
        else await api(admin + 'aliases', 'POST', { ...options, address: address(form) });
      }}
    >
      {!alias && <AddressFields label="Alias address" data={data} domain={domain} />}
      <Field label="Deliver to">
        <select name="owner" required defaultValue={alias?.owner_id || user?.id || ''}>
          <option value="">Choose a mailbox</option>
          {data.users
            .filter((u) => u.active && u.editable)
            .map((u) => (
              <option value={u.id} key={u.id}>
                {u.email}
              </option>
            ))}
        </select>
      </Field>
      <div className="permission-pair">
        <label className="checkbox">
          <input name="receive" type="checkbox" defaultChecked={alias?.receive ?? true} />
          Receive mail
        </label>
        <label className="checkbox">
          <input name="send_as" type="checkbox" defaultChecked={alias?.send_as ?? true} />
          Send as this alias
        </label>
      </div>
      <Field
        label="Expires at (optional)"
        help="Local time. Clear both permissions to pause the alias."
      >
        <input type="datetime-local" name="expires" defaultValue={localTime(alias?.expires_at)} />
      </Field>
      {alias && (
        <p className="hint">
          Changing the owner removes the old sender preferences for this alias.
        </p>
      )}
    </ActionForm>
  );
}
export function ForwardForm({
  data,
  user,
  domain,
  done,
  route,
}: FormProps & { route?: Forwarder }) {
  const standalone = route?.standalone ?? !user;
  const source = route?.address || user?.email;
  return (
    <>
      <p className="muted">
        {standalone
          ? 'A standalone forwarder has no inbox or password.'
          : 'Send a copy to other addresses or redirect all incoming mail.'}
      </p>
      <ActionForm
        done={done}
        action={async (form) => {
          const destinations = text(form, 'destinations')
            .split(/[\s,;]+/)
            .filter(Boolean);
          if (!destinations.length) throw new Error('Enter at least one destination.');
          await api(admin + 'forwarders', 'PUT', {
            address: source || address(form),
            standalone,
            keep_copy: form.has('keep'),
            destinations,
          });
        }}
      >
        {!source && <AddressFields label="Forwarding address" domain={domain} data={data} />}
        <Field
          label="Destinations"
          help="Up to 10 addresses, one per line. Use primary addresses for local mailboxes. External recipients receive a confirmation code."
        >
          <textarea
            rows={4}
            name="destinations"
            defaultValue={route?.targets.map((t) => t.destination).join('\n')}
            required
            placeholder="person@example.com"
          />
        </Field>
        {!standalone && (
          <label className="checkbox">
            <input type="checkbox" name="keep" defaultChecked={route?.keep_copy ?? true} />
            Keep a copy in this mailbox
          </label>
        )}
        <p className="hint">
          Internal delivery stops after one hop. Check Forwarders to confirm external addresses.
          Save again to resend expired codes.
        </p>
      </ActionForm>
    </>
  );
}
type Rules = {
  sieve: string;
  vacation: string;
  subject: string;
  starts_at: string | null;
  ends_at: string | null;
  days: number;
};
export function RulesForm({ user, done, mode }: { user: User; done: () => void; mode: string }) {
  const path = userPath(user) + '/rules';
  const rules = useLoad(() => api<Rules>(path), [path]);
  const value = rules.data;
  const [script, setScript] = useState<string>();
  if (rules.error) return <Notice error>{rules.error}</Notice>;
  if (!value) return <Loading />;
  const sieve = mode === 'filters';
  return (
    <ActionForm
      done={done}
      submit={sieve ? 'Save filters' : 'Save autoresponder'}
      action={async (form) => {
        const next = sieve
          ? { ...value, sieve: String(form.get('sieve') || '') }
          : {
              ...value,
              vacation: text(form, 'vacation'),
              subject: text(form, 'subject'),
              starts_at: timestamp(form, 'start'),
              ends_at: timestamp(form, 'end'),
              days: Number(form.get('days')),
            };
        await api(path, 'PUT', next);
      }}
    >
      {sieve ? (
        <>
          <Field
            label="Sieve script"
            help="Runs on incoming mail. Leave blank for normal delivery. Missing folders fall back to INBOX."
          >
            <textarea
              name="sieve"
              className="sieve-editor"
              rows={12}
              autoCapitalize="none"
              spellCheck={false}
              value={script ?? value.sieve}
              onChange={(e) => setScript(e.target.value)}
              maxLength={16384}
            />
          </Field>
          <button
            type="button"
            className="text-button"
            disabled={Boolean(script ?? value.sieve)}
            onClick={() =>
              setScript(
                'require ["fileinto", "envelope", "subaddress"];\n\nif envelope :detail "to" "invoices" {\n    fileinto "Invoices";\n    stop;\n}\n',
              )
            }
          >
            Insert plus-address example
          </button>
          <p className="hint">
            Use header, address, envelope, size or exists tests. Actions include keep, fileinto,
            flag changes, stop and discard. Discard permanently drops matching local mail. Configure
            redirects in Forwarding.
          </p>
        </>
      ) : (
        <>
          <Field label="Subject">
            <input name="subject" required maxLength={160} defaultValue={value.subject} />
          </Field>
          <Field label="Automatic reply" help="Clear the message to disable automatic replies.">
            <textarea name="vacation" rows={5} defaultValue={value.vacation} maxLength={8192} />
          </Field>
          <div className="form-grid">
            <Field label="Starts (optional)">
              <input type="datetime-local" name="start" defaultValue={localTime(value.starts_at)} />
            </Field>
            <Field label="Ends (optional)">
              <input type="datetime-local" name="end" defaultValue={localTime(value.ends_at)} />
            </Field>
          </div>
          <p className="hint">Times are local. Leave both dates empty to run continuously.</p>
          <Field label="Days between replies to the same sender">
            <input name="days" type="number" min={1} max={30} required defaultValue={value.days} />
          </Field>
        </>
      )}
    </ActionForm>
  );
}
