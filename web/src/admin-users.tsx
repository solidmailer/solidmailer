import { useState } from 'react';
import { api, bytes } from './api';
import type { User } from './api';
import { ActionForm, Empty, Field, Icon, Loading, Modal, Notice, text, useLoad } from './ui';

export function AdminUsers({ notify }: { notify: (message: string, error?: boolean) => void }) {
  const [epoch, setEpoch] = useState(0);
  const [editing, setEditing] = useState<User | 'new'>();
  const [reset, setReset] = useState<User>();
  const users = useLoad(() => api<User[]>('/api/admin/users'), [epoch]);
  return (
    <>
      <div className="section-heading">
        <div>
          <h1>Accounts</h1>
          <p>People, addresses and access to your server.</p>
        </div>
        <button className="button primary" onClick={() => setEditing('new')}>
          <Icon name="plus" size={17} />
          Create account
        </button>
      </div>
      {users.error && <Notice error>{users.error}</Notice>}
      {users.loading ? (
        <Loading />
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Account</th>
                <th>Role</th>
                <th>Storage limit</th>
                <th>Status</th>
                <th>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {users.data?.map((user) => (
                <tr key={user.id}>
                  <td>
                    <div className="person-cell">
                      <span className="avatar">
                        {(user.display_name || user.email).slice(0, 1).toUpperCase()}
                      </span>
                      <div>
                        <strong>{user.display_name}</strong>
                        <small>{user.email}</small>
                      </div>
                    </div>
                  </td>
                  <td>{user.role === 'admin' ? 'Administrator' : 'User'}</td>
                  <td>{bytes(user.quota_bytes)}</td>
                  <td>
                    <span className={`pill ${user.active ? 'positive' : ''}`}>
                      {user.active ? 'Active' : 'Suspended'}
                    </span>
                  </td>
                  <td>
                    <div className="table-actions">
                      <button className="text-button" onClick={() => setEditing(user)}>
                        Edit
                      </button>
                      <button className="text-button" onClick={() => setReset(user)}>
                        Reset password
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!users.data?.length && <Empty icon="users" title="No accounts" />}
        </div>
      )}
      {editing && (
        <Modal
          title={editing === 'new' ? 'Create account' : `Edit ${editing.email}`}
          close={() => setEditing(undefined)}
        >
          <ActionForm
            action={async (data) => {
              const options = {
                display_name: text(data, 'display_name'),
                role: text(data, 'role'),
                quota_bytes: Math.round(Number(data.get('quota')) * 1024 ** 3),
              };
              if (editing === 'new')
                await api('/api/admin/users', 'POST', {
                  ...options,
                  email: text(data, 'email'),
                  password: String(data.get('password') || ''),
                });
              else
                await api(`/api/admin/users/${editing.id}`, 'PUT', {
                  ...options,
                  active: data.get('active') === 'on',
                });
            }}
            done={() => {
              notify(editing === 'new' ? 'Account created.' : 'Account updated.');
              setEditing(undefined);
              setEpoch(epoch + 1);
            }}
          >
            {editing === 'new' && (
              <Field label="Email address">
                <input name="email" type="email" autoComplete="off" required autoFocus />
              </Field>
            )}
            <Field label="Display name">
              <input
                name="display_name"
                defaultValue={editing === 'new' ? '' : editing.display_name}
                required
                maxLength={256}
              />
            </Field>
            <Field label="Role">
              <select name="role" defaultValue={editing === 'new' ? 'user' : editing.role}>
                <option value="user">User</option>
                <option value="admin">Administrator</option>
              </select>
            </Field>
            <Field label="Storage limit (GiB)">
              <input
                name="quota"
                type="number"
                min="0.01"
                max="100000"
                step="0.01"
                required
                defaultValue={
                  editing === 'new'
                    ? 1
                    : Math.max(0.01, Math.round((editing.quota_bytes / 1024 ** 3) * 100) / 100)
                }
              />
            </Field>
            {editing === 'new' ? (
              <Field
                label="Initial password"
                help="Use at least 12 characters. Share this privately with the account owner."
              >
                <input
                  name="password"
                  type="password"
                  autoComplete="new-password"
                  minLength={12}
                  maxLength={1024}
                  required
                />
              </Field>
            ) : (
              <label className="checkbox">
                <input name="active" type="checkbox" defaultChecked={editing.active} />
                Account can sign in and receive mail
              </label>
            )}
          </ActionForm>
        </Modal>
      )}
      {reset && (
        <Modal title="Reset account password" close={() => setReset(undefined)}>
          <p className="muted">
            Resetting the password for {reset.email} also revokes its sessions and app credentials.
          </p>
          <ActionForm
            action={async (data) => {
              await api(`/api/admin/users/${reset.id}/password`, 'PUT', {
                password: String(data.get('password') || ''),
              });
            }}
            done={() => {
              notify('Password reset.');
              setReset(undefined);
            }}
          >
            <Field label="New password">
              <input
                name="password"
                type="password"
                minLength={12}
                maxLength={1024}
                required
                autoComplete="new-password"
              />
            </Field>
          </ActionForm>
        </Modal>
      )}
    </>
  );
}
