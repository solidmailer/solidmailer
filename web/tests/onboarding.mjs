import assert from 'node:assert/strict';
import path from 'node:path';
import { createHmac } from 'node:crypto';

// Emulate a separate authenticator with the key shown to the test account.
function authenticator(secret, offset = 0) {
  const bits = Array.from(secret, (c) =>
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0'),
  ).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map((octet) => parseInt(octet, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + offset));
  const mac = createHmac('sha1', key).update(counter).digest();
  const digits = (mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1000000;
  return String(digits).padStart(6, '0');
}
import { expect } from '@playwright/test';

export async function domainless(page, base, fixture, artifacts) {
  await page.setViewportSize({ width: 390, height: 844 });
  const button = (name) => page.getByRole('button', { name, exact: true });
  const link = (name) =>
    page
      .getByRole('navigation', { name: 'Administration' })
      .getByRole('link', { name, exact: true });
  const fits = async () =>
    assert.equal(
      await page.evaluate(
        () =>
          document.documentElement.scrollWidth <= window.innerWidth &&
          Array.from(document.querySelectorAll('.section-content,.settings-grid>.card')).every(
            (el) => el.scrollWidth <= el.clientWidth + 1,
          ),
      ),
      true,
    );
  await page.goto(base + '/setup');
  await page.getByLabel(/^Server hostname/).fill('mx.infrastructure.test');
  await fits();
  await page.screenshot({ path: path.join(artifacts, 'setup-mobile.png'), fullPage: true });
  await page.getByLabel(/^Setup token/).fill(fixture.token);
  await button('Continue').click();
  await page.getByLabel(/^Administrator username/).fill('first.operator');
  await page.getByLabel(/^Password/).fill(fixture.operatorPassword);
  await page.getByLabel('Confirm password', { exact: true }).fill(fixture.operatorPassword);
  await fits();
  await button('Continue').click();
  await page.getByLabel('TLS certificates').selectOption('later');
  const apiToggle = page.getByLabel('Enable API access');
  const basicToggle = page.getByLabel('Also require Basic Auth');
  await expect(apiToggle).not.toBeChecked();
  await apiToggle.check();
  await basicToggle.check();
  await page.getByLabel('API username').fill('api-operator');
  await page.getByLabel('API password').fill(fixture.userPassword);
  await fits();
  await button('Continue').click();
  await fits();
  await button('Finish without a mail domain').click();
  await expect(page.getByRole('heading', { name: 'Setup checklist' })).toBeVisible({
    timeout: 30000,
  });
  await fits();
  await page.screenshot({ path: path.join(artifacts, 'overview-mobile.png'), fullPage: true });
  assert.deepEqual(await page.evaluate(async () => (await fetch('/api/admin/domains')).json()), []);
  assert.deepEqual(await page.evaluate(async () => (await fetch('/api/admin/users')).json()), []);
  await button('Toggle navigation').click();
  await link('API').click();
  await expect(apiToggle).toBeChecked();
  await expect(basicToggle).toBeChecked();
  await expect(page.getByLabel('API username')).toHaveValue('api-operator');
  const ips = page.getByLabel('Allowed IPs');
  const rate = page.getByLabel('Requests per minute per IP');
  await ips.fill('127.0.0.1, 2001:db8::/32');
  await rate.fill('12');
  await button('Save API settings').click();
  await expect(ips).toHaveValue('127.0.0.1/32\n2001:db8::/32');
  await expect(rate).toHaveValue('12');
  await button('Create key').click();
  await page.getByLabel('Key name').fill('Mobile inventory');
  const permissions = page.getByLabel('Permissions', { exact: true });
  await expect(permissions).toHaveValue('admin_read');
  await permissions.selectOption('mail_read_send');
  await expect(page.getByLabel('Mailbox address')).toBeVisible();
  await permissions.selectOption('admin_read');
  await button('Generate key').click();
  const key = await page.getByLabel('API key', { exact: true }).inputValue();
  const headers = {
    'X-API-Key': key,
    Authorization:
      'Basic ' + Buffer.from('api-operator:' + fixture.userPassword).toString('base64'),
  };
  await button('Done').click();
  await expect(page.getByText('Mobile inventory')).toBeVisible();
  await fits();
  await button('Revoke').scrollIntoViewIfNeeded();
  await expect(button('Revoke')).toBeInViewport();
  await page.screenshot({ path: path.join(artifacts, 'api-mobile.png'), fullPage: true });
  const v1 = base + '/api/v1';
  const client = await page.request.get(v1, { headers });
  assert.equal(client.status(), 200);
  assert.equal((await client.json()).scope, 'admin_read');
  await apiToggle.uncheck();
  await button('Save API settings').click();
  await expect(button('Create key')).toHaveCount(0);
  assert.equal((await page.request.get(v1, { headers })).status(), 404);
  await apiToggle.check();
  await expect(basicToggle).toBeChecked();
  await expect(rate).toHaveValue('12');
  await button('Save API settings').click();
  await expect(button('Create key')).toBeVisible();
  assert.equal((await page.request.get(v1, { headers })).status(), 200);
  await button('Revoke').click();
  await button('Revoke key').click();
  await expect(page.getByText('Mobile inventory')).toHaveCount(0);
  assert.equal((await page.request.get(v1, { headers })).status(), 401);
  await button('Toggle navigation').click();
  await link('Server admins').click();
  await button('Add administrator').click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel(/^Administrator username/).fill('second.operator');
  await dialog.getByLabel(/^Password/).fill(fixture.userPassword);
  await dialog.getByLabel('Grant full server administration access.').check();
  await button('Create administrator').click();
  await expect(dialog).not.toBeVisible();
  await button('Suspend').click();
  await button('Suspend administrator').click();
  await expect(button('Enable')).toBeVisible();
  await button('Toggle navigation').click();
  await link('My profile').click();
  await expect(page.getByRole('heading', { name: 'Two-factor authentication' })).toBeVisible();
  await fits();
  await page.screenshot({ path: path.join(artifacts, 'admin-profile-mobile.png'), fullPage: true });
  await page.getByLabel('Confirm your password').fill(fixture.operatorPassword);
  await button('Set up authenticator').click();
  await expect(page.getByAltText('Authenticator setup QR code')).toBeVisible({ timeout: 15000 });
  await page.getByAltText('Authenticator setup QR code').evaluate((img) => img.decode());
  assert(
    await page
      .getByAltText('Authenticator setup QR code')
      .evaluate((img) => img.src.startsWith('data:image/svg+xml;base64,') && img.naturalWidth > 0),
  );
  const secret = await page.locator('.totp-key').textContent();
  await page.getByLabel(/^Authenticator code/).fill(authenticator(secret));
  await button('Enable two-factor authentication').click();
  await expect(button('Disable two-factor authentication')).toBeVisible();

  await button('Sign out').click();
  await page.getByLabel('Username or delegated email').fill('first.operator');
  await page.getByLabel('Password', { exact: true }).fill(fixture.operatorPassword);
  await button('Sign in').click();
  await expect(page.getByLabel(/^Authenticator code/)).toBeVisible({ timeout: 15000 });
  assert.equal(await page.evaluate(async () => (await fetch('/api/admin/me')).status), 401);
  // Next counter is in the accepted clock-skew window. The enrollment counter is spent.
  await page.getByLabel(/^Authenticator code/).fill(authenticator(secret, 1));
  await button('Sign in').click();
  await expect(page.getByRole('heading', { name: 'Setup checklist' })).toBeVisible({
    timeout: 15000,
  });
  await button('Toggle navigation').click();
  await link('Domains').click();
  await button('Add domain').click();
  await page.getByLabel('Domain name', { exact: true }).fill('unrelated.test');
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(dialog).not.toBeVisible({ timeout: 30000 });
  await button('Remove empty domain').click();
  await dialog.getByLabel('Type unrelated.test to confirm').fill('unrelated.test');
  await button('Remove domain').click();
  await expect(dialog).not.toBeVisible();
  await button('Toggle navigation').click();
  await link('Overview').click();
  await expect(page.getByRole('heading', { name: 'Setup checklist' })).toBeVisible();
}
