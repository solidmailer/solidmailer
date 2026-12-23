import { useState } from 'react';
import { api, date } from './api';
import { Code } from './auth';
import { type Notify, Pending, root, secret, usePanel } from './admin-tools';
import { ActionForm, Field, Modal, Notice, text, textLabel } from './ui';

type Mode = 'public' | 'restricted' | 'local' | 'disabled';
interface Policy {
  revision: string;
  api_revision: string;
  hostname: string;
  mode: Mode;
  management: boolean;
  public_port: number | null;
  management_port: number | null;
  local_available: boolean;
  webmail: boolean;
  api: boolean;
  api_public: boolean;
  two_factor: boolean;
  until: string | null;
  recovery_until: string | null;
}
export function WebInterfaces({ notify }: { notify: Notify }) {
  const panel = usePanel<Policy>('web-interfaces', notify);
  if (!panel.data) return <Pending error={panel.error} />;
  return (
    <Access
      key={panel.data.revision + panel.data.api_revision}
      current={panel.data}
      saved={() => {
        notify('Web interfaces saved.');
        panel.refresh();
        window.dispatchEvent(new Event('solidmailer:interfaces'));
      }}
    />
  );
}

function Access({ current, saved }: { current: Policy; saved: () => void }) {
  const [mode, setMode] = useState(current.mode);
  const [hostname, setHostname] = useState(current.hostname);
  const [management, setManagement] = useState(current.management);
  const [webmail, setWebmail] = useState(current.webmail);
  const [automation, setAutomation] = useState(current.api);
  const [confirming, confirm] = useState(false);
  const [permanent, setPermanent] = useState(false);
  const panelChange =
    mode !== current.mode ||
    hostname.trim() !== current.hostname ||
    (mode === 'public' && management !== current.management) ||
    permanent;
  const changed = panelChange || webmail !== current.webmail || automation !== current.api;
  const managementPort = current.management_port;
  const port = current.public_port;
  const labels = {
    public: textLabel('Public HTTPS'),
    restricted: textLabel('Management port only'),
    local: textLabel('Local only'),
    disabled: textLabel('Disabled'),
  };
  return (
    <section className="card">
      <div className="card-heading">
        <h2>Web interfaces</h2>
        <span className="pill">{labels[current.mode]}</span>
      </div>
      {current.recovery_until && (
        <Notice>Local recovery until {date(current.recovery_until)}</Notice>
      )}
      {current.until && <Notice>Temporary access until {date(current.until)}</Notice>}
      <div className="form">
        <div className="form-grid">
          <Field label="Administration panel">
            <select
              value={mode}
              onChange={(e) => {
                setMode(e.target.value as Mode);
                if (e.target.value !== 'public') setHostname(current.hostname);
                setPermanent(false);
              }}
            >
              <option value="public" disabled={!port}>
                {labels.public} {port && '(' + port + ')'}
              </option>
              <option value="restricted" disabled={!managementPort}>
                {labels.restricted} {managementPort && '(' + managementPort + ')'}
              </option>
              <option value="local" disabled={!current.local_available}>
                {labels.local}
              </option>
              <option value="disabled">{labels.disabled}</option>
            </select>
          </Field>
          {mode === 'public' && (
            <Field label="Admin hostname" help="Leave empty to use the mail hostname.">
              <input
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="admin.example.com"
                maxLength={253}
              />
            </Field>
          )}
        </div>
        {mode === 'public' && managementPort && (
          <label className="checkbox">
            <input
              type="checkbox"
              checked={management}
              onChange={(e) => setManagement(e.target.checked)}
            />
            Allow administration on the management port ({managementPort})
          </label>
        )}
        {mode === 'restricted' && (
          <p className="hint">Restrict the management port to trusted IPs in your firewall.</p>
        )}
        {mode === 'local' && (
          <p className="hint">
            Use an SSH tunnel to the loopback address on port {managementPort}.
          </p>
        )}
        {mode === 'disabled' && (
          <p className="hint">
            The CLI can restore access. Webmail and API settings stay separate.
          </p>
        )}
        {current.until && mode !== 'disabled' && (
          <label className="checkbox">
            <input
              type="checkbox"
              checked={permanent}
              onChange={(e) => setPermanent(e.target.checked)}
            />
            Keep the panel enabled after the deadline
          </label>
        )}
        <label className="checkbox">
          <input type="checkbox" checked={webmail} onChange={(e) => setWebmail(e.target.checked)} />
          Enable webmail on all sites
        </label>
        <label className="checkbox">
          <input
            type="checkbox"
            checked={automation}
            onChange={(e) => setAutomation(e.target.checked)}
          />
          Enable REST API
        </label>
        <a className="text-button" href="#admin/api">
          API keys and access rules
        </a>
        <div className="form-actions">
          <button
            type="button"
            className="button primary"
            disabled={!changed}
            onClick={() => confirm(true)}
          >
            Review changes
          </button>
        </div>
      </div>
      {confirming && (
        <Modal title="Confirm web access" close={() => confirm(false)}>
          <ActionForm
            submit="Apply changes"
            action={async (form) => {
              const result = await api<{ signed_out: boolean }>(root + 'web-interfaces', 'PUT', {
                revision: current.revision,
                api_revision: current.api_revision,
                mode,
                hostname: hostname.trim(),
                management,
                webmail,
                api: automation,
                permanent,
                confirm: form.has('confirm'),
                password: secret(form, 'password'),
                code: text(form, 'code'),
              });
              confirm(false);
              if (result.signed_out) window.dispatchEvent(new Event('solidmailer:panel-closed'));
              else saved();
            }}
          >
            <dl className="details">
              <dt>Administration</dt>
              <dd>
                {labels[mode]}
                {mode === 'public' && hostname.trim() && ' · ' + hostname.trim()}
                {mode === 'public' && (
                  <span>
                    {' '}
                    · {port}
                    {management && managementPort && ' + ' + managementPort}
                  </span>
                )}
              </dd>
              <dt>Webmail</dt>
              <dd>{webmail ? 'On' : 'Off'}</dd>
              <dt>REST API</dt>
              <dd>{automation ? (current.api_public ? 'On' : 'Management port only') : 'Off'}</dd>
            </dl>
            {panelChange && (
              <Notice>
                All administrators will be signed out. For local recovery over SSH, run{' '}
                <code>sudo solidmailer doctor --recover-panel</code>
              </Notice>
            )}
            {current.until && mode !== 'disabled' && panelChange && (
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={permanent}
                  required
                  onChange={(e) => setPermanent(e.target.checked)}
                />
                Make this change permanent
              </label>
            )}
            {current.webmail && !webmail && (
              <Notice>Webmail users will be signed out on every site.</Notice>
            )}
            {automation && !current.api && <Notice>Existing API keys will become active.</Notice>}
            <Field label="Administrator password">
              <input
                type="password"
                autoComplete="current-password"
                name="password"
                required
                maxLength={1024}
              />
            </Field>
            {current.two_factor && <Code />}
            <label className="checkbox">
              <input name="confirm" type="checkbox" required />
              {panelChange ? 'I have access to the server CLI' : 'I confirm these changes'}
            </label>
          </ActionForm>
        </Modal>
      )}
    </section>
  );
}
