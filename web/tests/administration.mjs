import { verifyDirectory } from './directory.mjs';
import assert from 'node:assert/strict';
import path from 'node:path';
import { expect } from '@playwright/test';

export async function verifyAdministration(browser, base, fixture, artifacts) {
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1440, height: 1000 },
  });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  try {
    await page.goto(`${base}/admin/`);
    await page.getByLabel('Username or delegated email', { exact: true }).fill('operator');
    await page.getByLabel('Password', { exact: true }).fill(fixture.operatorPassword);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(
      page.getByRole('heading', { name: 'Connect external APIs', exact: true }),
    ).toBeVisible();
    await expect(page.getByRole('link', { name: 'Account', exact: true })).toHaveCount(0);
    await page.getByRole('link', { name: 'Administrator profile', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'My profile', exact: true })).toBeVisible();
    await page.getByRole('link', { name: 'Admin', exact: true }).click();
    const actions = [];
    await page.route('**/api/admin/updates', (route) =>
      route.fulfill({
        json: {
          installed: '0.3.0',
          latest: '0.3.1',
          schema: 6,
          compatible: true,
          newer: true,
          target: 'x86_64',
          versions: [],
        },
      }),
    );
    await page.route('**/api/admin/updates/components', (route) => {
      if (route.request().method() === 'POST') {
        actions.push(route.request().postDataJSON().action);
        return route.fulfill({ status: 202, body: '' });
      }
      return route.fulfill({
        json: {
          interval: 1,
          checked: 1797868800,
          automatic: actions.includes('enable'),
          security_supported: true,
          clamav: 'ClamAV 1.5.4/12345',
          database: '19.0',
          rspamd: true,
          signature_file: 1797868800,
          map_refreshed: 1797868800,
          packages: [
            {
              name: 'clamav',
              installed: '1.5.4',
              candidate: '1.5.5',
              available: true,
              security: true,
              managed: true,
              updatable: true,
            },
            { name: 'rspamd', installed: '4.3', candidate: '4.3', managed: false },
            { name: 'postgresql', installed: '19.0', candidate: '19.0', managed: true },
          ],
        },
      });
    });
    await page.getByRole('link', { name: 'Updates', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Install release' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Update Rspamd' })).toHaveCount(0);
    await expect(page.getByText('Externally managed')).toBeVisible();
    await page.screenshot({ path: path.join(artifacts, 'updates.png'), fullPage: true });
    await page.getByRole('button', { name: 'Enable', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Disable', exact: true })).toBeVisible();
    await page.setViewportSize({ width: 375, height: 852 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    assert(
      await page
        .locator('.update-panel .ops-table')
        .evaluateAll(
          (tables) =>
            tables.length === 2 && tables.every((t) => t.scrollWidth <= t.clientWidth + 1),
        ),
    );
    await page.screenshot({ path: path.join(artifacts, 'updates-mobile.png'), fullPage: true });
    page.once('dialog', (dialog) => dialog.accept());
    await page.getByRole('button', { name: 'Update ClamAV' }).click();
    await expect.poll(() => actions.join(',')).toBe('enable,clamav');
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.getByRole('link', { name: 'Protocols', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'IMAP (TLS)', exact: true })).toBeVisible();
    await expect(page.getByText('993', { exact: true })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'CalDAV', exact: true })).toBeVisible();
    await page.screenshot({ path: path.join(artifacts, 'protocols.png'), fullPage: true });
    await page.getByRole('link', { name: 'Logs', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Logs', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Log settings', exact: true }).click();
    await page.getByLabel('Retention days for tls', { exact: true }).fill('3');
    await page.getByLabel('Minimum level for imap', { exact: true }).selectOption('30');
    await page.getByRole('button', { name: 'Save log settings', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Log settings saved.' })).toBeVisible();
    await page.getByRole('button', { name: 'Log settings', exact: true }).click();
    await expect(page.getByLabel('Retention days for tls', { exact: true })).toHaveValue('3');
    await expect(page.getByLabel('Minimum level for imap', { exact: true })).toHaveValue('30');
    await page.screenshot({ path: path.join(artifacts, 'logs.png'), fullPage: true });
    await page.getByRole('link', { name: 'Domains', exact: true }).click();
    await page.getByRole('button', { name: 'DNS settings', exact: true }).click();
    let dialog = page.getByRole('dialog', { name: 'DNS settings', exact: true });
    await dialog.getByLabel('Public server IPv4', { exact: true }).fill('203.0.113.10');
    await dialog.getByRole('button', { name: 'Save DNS settings', exact: true }).click();
    await expect(dialog).not.toBeVisible();
    await page.getByRole('button', { name: 'Check DNS', exact: true }).click();
    dialog = page.getByRole('dialog', { name: 'DNS check for example.test', exact: true });
    await expect(dialog.getByText('DNS needs attention', { exact: true })).toBeVisible({
      timeout: 60000,
    });
    await expect(dialog.getByText('MX · example.test', { exact: true })).toBeVisible();
    await page.screenshot({ path: path.join(artifacts, 'dns-check.png'), fullPage: true });
    await dialog.getByRole('button', { name: 'Close dialog', exact: true }).click();
    // The Rust provider test covers Cloudflare HTTP behavior. This browser
    // fixture supplies API responses so no live DNS zone or token is needed.
    let connected = false;
    let created = false;
    let savedToken;
    const token = 'opaque-browser-cloudflare-test-token';
    const integration = `${base}/api/admin/integrations/cloudflare`;
    await page.route(integration, async (route) => {
      if (route.request().method() === 'PUT') {
        savedToken = route.request().postDataJSON().token;
        connected = true;
      }
      if (route.request().method() === 'DELETE') connected = false;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ connected, updated_at: connected ? '2026-12-14T00:00:00Z' : null }),
      });
    });
    const provider = `${base}/api/admin/domains/example.test/cloudflare`;
    const plan = () => ({
      domain: 'example.test',
      revision: created ? 'reviewed-after' : 'reviewed-before',
      missing: created ? 0 : 1,
      conflicts: 0,
      records: [
        {
          record: { kind: 'MX', name: 'example.test', content: 'mail.example.test', priority: 10 },
          zone: 'example.test',
          status: created ? 'correct' : 'missing',
          detail: 'Mail MX record',
          existing: [],
        },
      ],
    });
    await page.route(provider, async (route) => {
      if (route.request().method() === 'POST') {
        assert.equal(route.request().postDataJSON().revision, 'reviewed-before');
        created = true;
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ created: 1, plan: plan() }),
        });
      } else
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(plan()),
        });
    });
    await page.getByRole('link', { name: 'Overview', exact: true }).click();
    await page.getByLabel('Cloudflare API token', { exact: true }).fill(token);
    await page.getByRole('button', { name: 'Connect Cloudflare', exact: true }).click();
    await expect(
      page.getByRole('button', { name: 'Replace Cloudflare token', exact: true }),
    ).toBeVisible();
    assert.equal(savedToken, token);
    await expect(page.getByLabel('Cloudflare API token', { exact: true })).toHaveValue('');
    assert.equal(
      await page.evaluate(
        (token) => Object.values(localStorage).some((v) => v.includes(token)),
        token,
      ),
      false,
    );
    await page.getByRole('link', { name: 'Domains', exact: true }).click();
    await page.getByRole('button', { name: 'Check Cloudflare', exact: true }).click();
    dialog = page.getByRole('dialog', { name: 'Cloudflare for example.test', exact: true });
    await dialog
      .getByRole('button', { name: 'Add 1 missing records to Cloudflare', exact: true })
      .click();
    await expect(
      dialog.getByText('0 missing · 0 conflicts · 1 correct', { exact: true }),
    ).toBeVisible();
    assert(created);
    await dialog.getByRole('button', { name: 'Close dialog', exact: true }).click();
    await page.getByRole('link', { name: 'Overview', exact: true }).click();
    await page.getByRole('button', { name: 'Disconnect Cloudflare', exact: true }).click();
    await expect(
      page.getByRole('button', { name: 'Connect Cloudflare', exact: true }),
    ).toBeVisible();
    await verifyDirectory(page, browser, base, fixture, artifacts);
    assert.deepEqual(errors, []);
    console.log(
      'DNS diagnostics, provider controls, log settings, protocols and profile navigation browser checks passed.',
    );
  } finally {
    await context.close();
  }
}
