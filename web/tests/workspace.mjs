import { expect } from '@playwright/test';
import assert from 'node:assert/strict';
import path from 'node:path';
const button = (page, name) => page.getByRole('button', { name, exact: true });
const link = (page, name) => page.getByRole('link', { name, exact: true });
const field = (page, name) => page.getByLabel(name, { exact: true });
export async function serverTools(page, artifacts) {
  const nav = page.getByRole('navigation', { name: 'Administration' });
  for (const [section, title] of [
    ['Monitoring', 'Server health'],
    ['Protocols', 'Client access'],
    ['Backups', 'Backup history'],
    ['Migrations', 'Migrations'],
    ['Diagnostics', 'Diagnostics'],
    ['Tracking', 'Message tracking'],
    ['Rspamd', 'Authentication'],
    ['Deliverability', 'External delivery test'],
    ['Certificates', 'Renewal history'],
    ['Audit history', 'Audit history'],
    ['Quarantine', 'Quarantine'],
    ['Notifications', 'Notifications'],
    ['Webmail settings', 'Additional webmail sites'],
    ['Mailing lists', 'Mailing lists'],
    ['Server settings', 'Sending limits'],
  ]) {
    await link(nav, section).click();
    await expect(page.getByRole('heading', { name: title, exact: true })).toBeVisible();
    await expect(page.locator('.section-content').getByRole('alert')).toHaveCount(0);
    if (section === 'Protocols') {
      await expect(field(page, 'IMAP')).toBeChecked();
      await expect(field(page, 'Require app passwords')).not.toBeChecked();
      await field(page, 'Apply to').selectOption({ label: 'admin@example.test' });
      await expect(field(page, 'CalDAV')).toBeChecked();
      await button(page, 'Save client access').click();
      await expect(page.getByText('Client access saved.')).toBeVisible();
    }
    if (section === 'Rspamd') {
      await expect(page.getByRole('heading', { name: 'Outbound protection' })).toBeVisible();
      await page.getByText('Sending limits and learning', { exact: true }).click();
      await expect(field(page, 'Recipients per minute')).toHaveValue('60');
    }
    if (section === 'Diagnostics') {
      await expect(button(page, 'Run diagnostics')).toBeVisible();
      await expect(field(page, 'Domain')).toHaveValue('example.test');
    }
    if (section === 'Migrations') {
      let calls = 0;
      const discovery = '**/api/admin/migrations/discover';
      const sync = '**/api/admin/migrations/sync';
      await page.route(discovery, (r) =>
        r.fulfill({ json: [{ folder: 'Travel.Photos', destination: 'Travel/Photos' }] }),
      );
      await page.route(sync, (r) => {
        const body = r.request().postDataJSON();
        assert.equal(body.destination, 'Travel/Photos');
        assert.equal(body.folder, 'Travel.Photos');
        calls++;
        return r.fulfill({
          json: {
            verified: calls,
            expected: 2,
            more: calls === 1,
            status: calls === 1 ? 'copying' : 'verified',
            problem: '',
          },
        });
      });
      await button(page, 'Add source').click();
      await button(page, 'Remove source').last().click();
      await field(page, 'Destination mailbox').fill('admin@example.test');
      await field(page, 'IMAP hostname (TLS, 993)').fill('imap.example.test');
      await field(page, 'Source login').fill('example');
      await field(page, 'Source password').fill('local-test-only');
      await button(page, 'Discover folders').click();
      await expect(field(page, 'Destination')).toHaveValue('Travel/Photos');
      await button(page, 'Copy and verify').click();
      await expect(page.getByText('verified 2/2')).toBeVisible();
      assert.equal(calls, 2);
      await button(page, 'Clear credentials and form').click();
      await expect(field(page, 'Source password')).toHaveValue('');
      await page.unroute(discovery);
      await page.unroute(sync);
    }
    if (section === 'Monitoring')
      await page.screenshot({ path: path.join(artifacts, 'monitor.png') });
  }
  await field(page, 'Mailbox or domain').fill('example.test');
  await field(page, 'Hourly').fill('200');
  await field(page, 'Daily').fill('800');
  await button(page, 'Save limit').click();
  await expect(page.getByRole('cell', { name: 'example.test', exact: true })).toBeVisible();
  await link(nav, 'Webmail settings').click();
  await button(page, 'Add hostname').click();
  const dlg = page.getByRole('dialog');
  await field(dlg, 'Webmail hostname').fill('team.example.test');
  await field(dlg, 'Mail domain').fill('example.test');
  await field(dlg, 'Brand name').fill('Team mail');
  await button(dlg, 'Save').click();
  await expect(page.getByRole('cell', { name: 'Team mail', exact: true })).toBeVisible();
  await link(nav, 'Overview').click();
}
export async function personalTools(page, fixture, artifacts) {
  const dlg = page.getByRole('dialog');
  const save = async () => {
    await button(dlg, 'Save').click();
    await expect(dlg).toHaveCount(0);
  };
  await link(page, 'Contacts').click();
  await button(page, 'New contact').click();
  await field(dlg, 'Name').fill('Project Team');
  await field(dlg, 'Email').fill('team@example.test');
  await save();
  await expect(button(page, 'Project Team')).toBeVisible();
  await link(page, 'Calendar').click();
  await button(page, 'New event').click();
  await field(dlg, 'Title').fill('Project session');
  await save();
  await expect(button(page, 'Project session')).toBeVisible();
  await link(page, 'Files').click();
  await button(page, 'New folder').click();
  await field(dlg, 'Name').fill('Notes');
  await save();
  await button(page, 'Notes').click();
  await page
    .locator('input[type=file]')
    .setInputFiles({ name: 'one.txt', mimeType: 'text/plain', buffer: Buffer.from('small file') });
  await expect(button(page, 'one.txt')).toBeVisible();
  const downloaded = page.waitForEvent('download');
  await button(page, 'one.txt').click();
  assert.equal((await downloaded).suggestedFilename(), 'one.txt');
  await link(page, 'Account settings').click();
  await field(page, 'Theme').selectOption('dark');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await button(page, 'Create app password').click();
  await field(dlg, 'Client name').fill('Browser fixture');
  await expect(field(dlg, 'IMAP')).toBeChecked();
  await expect(field(dlg, 'SMTP')).toBeChecked();
  await expect(field(dlg, 'POP3')).not.toBeChecked();
  await field(dlg, 'Expires').selectOption('30');
  await button(dlg, 'Create app password').click();
  await expect(field(dlg, 'App password')).toHaveValue(/^smapp_[A-Z2-7]{32}$/);
  await button(dlg, 'Done').click();
  await expect(page.getByText('IMAP · SMTP', { exact: true })).toBeVisible();
  page.once('dialog', (dialog) => dialog.accept());
  await button(page.locator('.credential-list'), 'Revoke').click();
  await expect(page.getByText('Browser fixture')).toHaveCount(0);
  await button(page, 'Filters & vacation').click();
  await field(page, 'Contains').fill('mailing-list.test');
  await field(page, 'Action').selectOption('Archive');
  await button(page, 'Add rule').click();
  await button(page, 'Save rules').click();
  await expect(page.getByText('Rules saved.', { exact: true })).toBeVisible();
  await button(page, 'Devices & two-factor authentication').click();
  await expect(page.getByText('This device', { exact: true })).toBeVisible();
  await link(page, 'Mail').click();
  await button(page, 'New message').click();
  await expect(page.locator('#recipients option[value="team@example.test"]')).toHaveCount(1);
  await field(dlg, 'To').fill('team@example.test');
  await field(dlg, 'Subject').fill('Autosaved rich message');
  await button(dlg, 'Rich text').click();
  await dlg.locator('[contenteditable=true]').fill('Saved with an inline logo');
  await dlg.getByLabel('Inline image').setInputFiles('public/assets/icon192.png');
  await expect(dlg.getByText('Draft saved', { exact: true })).toBeVisible({ timeout: 15000 });
  await page.screenshot({ path: path.join(artifacts, 'rich-dark.png') });
  await button(dlg, 'Save draft').click();
  await expect(dlg).toHaveCount(0);
  await page
    .getByRole('navigation', { name: 'Mail folders' })
    .getByRole('button', { name: /^Drafts/ })
    .click();
  await page.getByRole('button', { name: /Autosaved rich message/ }).click();
  await button(page, 'Edit draft').click();
  await expect(dlg.locator('[contenteditable=true]')).toContainText('Saved with an inline logo');
  await expect(dlg.locator('[contenteditable=true] img')).toHaveCount(1);
  await field(dlg, 'Delivery time').selectOption('30');
  // A refresh may take longer than a click on the previous draft.
  const resume = Promise.withResolvers();
  let refreshing = false;
  const holdDrafts = async (route) => {
    const calls = route.request().postDataJSON()?.methodCalls || [];
    if (calls.some(([method]) => method === 'Email/query')) {
      refreshing = true;
      await resume.promise;
    }
    await route.fallback();
  };
  // The list query runs exclusively. Pausing an earlier query would also
  // block the draft save that must finish before the scheduling request.
  await page.route(
    '**/api/mail/scheduled',
    async (route) => {
      await page.route('**/jmap', holdDrafts);
      await route.fallback();
    },
    { times: 1 },
  );
  const draftRow = page.getByRole('button', { name: /Autosaved rich message/ });
  try {
    await button(dlg, 'Send message').click();
    await expect(button(page, 'Undo send')).toBeVisible();
    await expect.poll(() => refreshing).toBe(true);
    await expect(draftRow).toHaveCount(0);
    await expect(button(page, 'Edit draft')).toHaveCount(0);
  } finally {
    resume.resolve();
    await page.unroute('**/jmap', holdDrafts);
  }
  await draftRow.click();
  await button(page, 'Edit draft').click();
  await expect(
    page.getByText('Cancel the scheduled send before editing this draft.', { exact: true }),
  ).toBeVisible();
  await expect(dlg).toHaveCount(0);
  await button(page, 'Undo send').click();
  await expect(page.getByText('Send canceled. Saved in Drafts.', { exact: true })).toBeVisible();
  await button(page, 'Advanced search').click();
  await field(dlg, 'Subject').fill('Autosaved rich message');
  await button(dlg, 'Search').click();
  await expect(page.getByRole('heading', { name: 'All folders' })).toBeVisible();
  await field(page, 'Select Autosaved rich message').check();
  await button(page, 'Read').click();
  await expect(button(page, 'Read')).toHaveCount(0);
  await link(page, 'Account settings').click();
  await field(page, 'Theme').selectOption('light');
  const peer = await page.context().newPage();
  await peer.goto(new URL('/#mail', page.url()).href);
  await expect(peer.locator('.account-label')).toHaveText('Browser Administrator');
  await button(page, 'Add mailbox').click();
  await field(dlg, 'Email address').fill('bob@example.test');
  await field(dlg, 'Password').fill(fixture.userPassword);
  const signedIn = page.waitForResponse(
    (r) => new URL(r.url()).pathname === '/api/login' && r.request().method() === 'POST',
    { timeout: 30000 },
  );
  await button(dlg, 'Sign in').click();
  assert.equal((await signedIn).status(), 200);
  await expect(page.locator('.account-label')).toHaveText('Bob Browser');
  await peer.reload();
  await expect(peer.locator('.account-label')).toHaveText('Browser Administrator');
  await button(peer, 'Switch mailbox').click();
  await peer
    .getByRole('dialog')
    .getByRole('button', { name: /All inboxes/ })
    .click();
  await expect(peer.getByRole('heading', { name: 'All inboxes' })).toBeVisible();
  await expect(peer.getByRole('button', { name: /Unified inbox probe/ }).first()).toBeVisible();
  await button(peer, 'Switch mailbox').click();
  await peer
    .getByRole('dialog')
    .getByRole('button', { name: /^admin@example.test/ })
    .click();
  await peer.close();
  await link(page, 'Account settings').click();
  await button(page, 'admin@example.test').click();
  await expect(page.locator('.account-label')).toHaveText('Browser Administrator');
  const reopened = await page.context().newPage();
  await reopened.goto(new URL('/#mail', page.url()).href);
  await expect(reopened.locator('.account-label')).toHaveText('Browser Administrator');
  await reopened.close();
  await expect(page.getByRole('heading', { name: 'Inbox', exact: true })).toBeVisible();
}
