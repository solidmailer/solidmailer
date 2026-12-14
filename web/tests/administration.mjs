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
    await page.getByLabel('Email address', { exact: true }).fill('admin@example.test');
    await page.getByLabel('Password', { exact: true }).fill(fixture.adminPassword);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(
      page.getByRole('heading', { name: 'Connect external APIs', exact: true }),
    ).toBeVisible();
    await expect(page.getByRole('link', { name: 'Account', exact: true })).toHaveCount(0);
    await page.getByRole('link', { name: 'Account settings', exact: true }).click();
    await expect(
      page.getByRole('heading', { name: 'Make yourself at home.', exact: true }),
    ).toBeVisible();
    await page.getByRole('link', { name: 'Admin', exact: true }).click();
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
