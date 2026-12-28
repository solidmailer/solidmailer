import assert from 'node:assert/strict';
import path from 'node:path';
import { expect } from '@playwright/test';

export async function standaloneWebmail(browser, page, base, fixture, artifacts) {
  const button = (p, name) => p.getByRole('button', { name, exact: true });
  const press = async (name) => button(page, name).click();
  const host = 'webmail.example.test';
  const origin = base.replace('127.0.0.1', host);
  const credentials = {
    username: 'readers',
    password: 'webmail only shared test password',
    origin,
  };
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(base + '/setup');
  await page.getByLabel(/^Setup token/).fill(fixture.token);
  await page.getByLabel(/^Server hostname/).fill('mail.example.test');
  const dedicated = page.getByLabel('Use a separate webmail hostname');
  await expect(dedicated).not.toBeChecked();
  await dedicated.check();
  await expect(page.getByLabel(/^Webmail hostname/)).toHaveValue(host);
  const gate = page.getByLabel(/^Require an extra webmail password/);
  await expect(gate).not.toBeChecked();
  await gate.check();
  await page.getByLabel('Webmail browser username').fill(credentials.username);
  await page.getByLabel('Webmail browser password').fill(credentials.password);
  await page.getByLabel('Confirm browser password').fill(credentials.password);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  await press('Continue');
  await page.getByLabel(/^Administrator username/).fill('operator');
  await page.getByLabel(/^Password/).fill(fixture.operatorPassword);
  await page.getByLabel('Confirm password', { exact: true }).fill(fixture.operatorPassword);
  await press('Continue');
  await page.getByLabel('TLS certificates').selectOption('later');
  await press('Continue');
  await page.getByLabel('Add a mail domain now').check();
  await page.getByLabel(/^Mail domain/).fill('example.test');
  await page.getByLabel('Create the first mailbox').check();
  await page.getByLabel(/^Mailbox address/).fill('member');
  await page.getByLabel(/^Mailbox password/).fill(fixture.userPassword);
  await press('Create my server');
  await expect(page.getByRole('heading', { name: 'Setup checklist' })).toBeVisible({
    timeout: 30000,
  });
  await press('Toggle navigation');
  await page.getByRole('link', { name: 'Webmail settings', exact: true }).click();
  await expect(gate).toBeChecked();
  await expect(page.getByRole('link', { name: origin + '/' })).toHaveAttribute(
    'href',
    origin + '/',
  );
  await expect(page.getByLabel(/^Webmail hostname/)).toHaveValue(host);
  await expect(page.getByLabel('New browser password')).toHaveValue('');
  await page.screenshot({ path: path.join(artifacts, 'webmail-admin-mobile.png'), fullPage: true });
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  const mailContext = await browser.newContext({
    ignoreHTTPSErrors: true,
    httpCredentials: credentials,
  });
  const mail = await mailContext.newPage();
  const errors = [];
  mail.on('pageerror', (err) => errors.push(err.message));
  await mail.goto(base + '/');
  await expect(mail).toHaveURL(origin + '/');
  await expect(mail).toHaveTitle('solidMailer Webmail');
  await expect(mail.getByRole('link', { name: 'Administration' })).toHaveCount(0);
  await mail.getByLabel('Email address', { exact: true }).fill('member@example.test');
  await mail.getByLabel('Password', { exact: true }).fill(fixture.userPassword);
  const mailbox = mail.waitForResponse((r) => r.url() === origin + '/jmap' && r.status() === 200);
  await button(mail, 'Sign in').click();
  await mailbox;
  await expect(button(mail, 'Sign out')).toBeVisible();
  await expect(mail.getByRole('link', { name: 'Admin', exact: true })).toHaveCount(0);
  await mail.reload();
  await expect(button(mail, 'Sign out')).toBeVisible();
  await mail.screenshot({ path: path.join(artifacts, 'webmail-only.png'), fullPage: true });
  await button(mail, 'Sign out').click();
  await expect(button(mail, 'Sign in')).toBeVisible();
  await mailContext.close();
  assert.deepEqual(errors, []);
  await gate.uncheck();
  await press('Save webmail settings');
  await expect(page.getByText('Webmail settings saved.', { exact: true })).toBeVisible();
  await expect(gate).not.toBeChecked();
  const open = await page.context().newPage();
  await open.goto(origin + '/');
  await expect(button(open, 'Sign in')).toBeVisible();
  await open.close();
  await dedicated.uncheck();
  const saved = page.waitForResponse(
    (r) => r.url() === base + '/api/admin/webmail' && r.request().method() === 'PUT',
  );
  await press('Save webmail settings');
  assert.equal((await saved).status(), 200);
  await page.goto(base + '/');
  await expect(page.getByRole('link', { name: 'Administration', exact: true })).toHaveCount(0);
  await expect(button(page, 'Sign in')).toBeVisible();
}
