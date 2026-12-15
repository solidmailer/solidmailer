import path from 'node:path';
import { expect } from '@playwright/test';

export async function verifyDirectory(page, browser, base, fixture, artifacts) {
  const button = (name) => page.getByRole('button', { name, exact: true });
  const link = (name) => page.getByRole('link', { name, exact: true });
  const dialog = page.getByRole('dialog');
  const submit = async (name = 'Save') => {
    await dialog.getByRole('button', { name, exact: true }).click();
    await expect(dialog).not.toBeVisible({ timeout: 30000 });
  };
  await link('Domains').click();
  await link('Manage domain').click();
  await button('Add email').click();
  await expect(dialog.getByLabel('Mail domain')).toHaveValue('example.test');
  await dialog.getByLabel('Email address').fill('sales');
  await dialog.getByLabel('Display name').fill('Sales');
  await dialog.getByLabel(/^Initial password/).fill(fixture.userPassword);
  await submit();
  const sales = page.getByRole('row').filter({ hasText: 'sales@example.test' });
  await expect(sales).toBeVisible();
  await page.screenshot({ path: path.join(artifacts, 'mailboxes.png'), fullPage: true });
  await sales.getByRole('button', { name: 'Manage', exact: true }).click();
  await button('Add alias').click();
  await dialog.getByLabel('Alias address').fill('invoices');
  await dialog.getByLabel('Send as this alias').uncheck();
  await submit();
  await expect(page.getByText('invoices@example.test', { exact: true })).toBeVisible();
  await button('Sieve filters').click();
  await button('Insert plus-address example').click();
  await submit('Save filters');
  await button('Autoresponder').click();
  await dialog.getByLabel('Automatic reply', { exact: true }).fill('We are on holiday.');
  await submit('Save autoresponder');
  await button('Set up forwarding').click();
  await dialog.getByLabel('Destinations', { exact: true }).fill('bob@example.test');
  await submit();
  await expect(page.getByText('Internal', { exact: true })).toBeVisible();
  await page.screenshot({ path: path.join(artifacts, 'mailbox-management.png'), fullPage: true });
  await button('Back to example.test').click();
  await page
    .getByRole('navigation', { name: 'Domain management' })
    .getByText('Routing', { exact: true })
    .click();
  await page.getByLabel('Catch-all mailbox').selectOption({ label: 'sales@example.test' });
  await button('Save routing').click();
  await expect(page.getByLabel('Catch-all mailbox').locator('option:checked')).toHaveText(
    'sales@example.test',
  );
  await link('Administrators').click();
  await page.getByLabel('Delegate to').selectOption({ label: 'sales@example.test' });
  await button('Grant access').click();
  await expect(button('Revoke access')).toBeVisible();
  const tenant = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 390, height: 844 },
  });
  try {
    const tab = await tenant.newPage();
    await tab.goto(base + '/admin/');
    await tab.getByLabel('Username or delegated email', { exact: true }).fill('sales@example.test');
    await tab.getByLabel('Password', { exact: true }).fill(fixture.userPassword);
    await tab.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(tab.getByRole('link', { name: 'Manage domain', exact: true })).toBeVisible({
      timeout: 30000,
    });
    await expect(tab.getByRole('link', { name: 'Authentication', exact: true })).toHaveCount(0);
    await expect(tab.getByText('Check Cloudflare', { exact: true })).toHaveCount(0);
    await tab.screenshot({ path: path.join(artifacts, 'domain-mobile.png'), fullPage: true });
  } finally {
    await tenant.close();
  }
  await button('Revoke access').click();
  await expect(button('Revoke access')).toHaveCount(0);
  await page
    .getByRole('navigation', { name: 'Domain management' })
    .getByRole('link', { name: 'Mailboxes', exact: true })
    .click();
  await expect(sales).toBeVisible();
}
