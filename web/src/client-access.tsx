import { date } from './api';
import { textLabel } from './ui';

const protocols = [
  ['imap', 'IMAP'],
  ['smtp', 'SMTP'],
  ['pop3', 'POP3'],
  ['jmap', 'JMAP'],
  ['caldav', 'CalDAV'],
  ['carddav', 'CardDAV'],
  ['webdav', 'WebDAV'],
] as const;
export type ClientPolicy = { protocols: string[]; app_only: boolean };
export type Credential = {
  id: string;
  label: string;
  created_at: string;
  protocols: string[];
  expires_at: string | null;
  last_used: string | null;
  last_protocol: string | null;
};
export function ProtocolChoices({
  selected,
  available,
}: {
  selected: string[];
  available?: string[];
}) {
  return (
    <fieldset className="client-protocols">
      <legend>Allowed protocols</legend>
      <div>
        {protocols.map(([name, label]) => {
          const enabled = !available || available.includes(name);
          return (
            <label className="checkbox" key={name}>
              <input
                type="checkbox"
                name="protocol"
                value={name}
                defaultChecked={enabled && selected.includes(name)}
                disabled={!enabled}
              />
              {label}
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}
export function CredentialInfo({ item }: { item: Credential }) {
  const expiry = item.expires_at;
  const expired = expiry && new Date(expiry).getTime() <= Date.now();
  return (
    <span>
      <strong>{item.label}</strong>
      <small>
        {protocols
          .filter(([name]) => item.protocols.includes(name))
          .map(([, label]) => label)
          .join(' · ')}
      </small>
      <small>
        {item.last_used ? (
          <>
            Last used {date(item.last_used)} · {item.last_protocol?.toUpperCase()}
          </>
        ) : (
          <>Created {date(item.created_at)}</>
        )}
      </small>
      <small>
        {expiry ? (
          <>
            {expired ? textLabel('Expired') : textLabel('Expires')} {date(expiry)}
          </>
        ) : (
          textLabel('No expiry')
        )}
      </small>
    </span>
  );
}
