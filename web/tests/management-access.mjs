import assert from 'node:assert/strict';
import path from 'node:path';
import { expect } from '@playwright/test';

export async function verifyManagementAccess(browser, base, fixture, artifacts) {
  const contexts = [];
  const errors = [];
  async function open(credentials) {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      ...(credentials ? { httpCredentials: { ...credentials, origin: base } } : {}),
    });
    contexts.push(context);
    const page = await context.newPage();
    page.on('pageerror', (error) => errors.push(error.message));
    return { context, page };
  }
  async function login(page, email = 'operator', password = fixture.operatorPassword) {
    const portal = new URL(page.url()).pathname === '/admin/';
    await page
      .getByLabel(portal ? 'Username or delegated email' : 'Email address', { exact: true })
      .fill(email);
    await page.getByLabel('Password', { exact: true }).fill(password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();
  }
  async function security(page) {
    await page.getByRole('link', { name: 'Authentication', exact: true }).click();
    await expect(
      page.getByRole('heading', { name: 'Management access', exact: true }),
    ).toBeVisible();
    return page
      .locator('section.card')
      .filter({ has: page.getByRole('heading', { name: 'Management access', exact: true }) });
  }
  async function save(card) {
    const saved = card
      .page()
      .waitForResponse(
        (response) =>
          response.url() === `${base}/api/admin/management-access` &&
          response.request().method() === 'PUT',
      );
    await card.getByRole('button', { name: 'Save management access', exact: true }).click();
    assert.equal((await saved).status(), 200);
    await expect(
      card.getByRole('button', { name: 'Save management access', exact: true }),
    ).toBeEnabled();
    await expect(card.getByRole('alert')).toHaveCount(0);
  }
  try {
    const original = await open();
    const initial = original.page.waitForResponse(`${base}/api/me`);
    await original.page.goto(base);
    assert.equal((await initial).headers()['www-authenticate'], 'Bearer realm="solidMailer"');
    await original.page.goto(base + '/admin/');
    await login(original.page);
    // Older bookmarks must pass through the canonical, gateable portal too.
    await original.page.goto(`${base}/#admin/security`);
    await expect(original.page).toHaveURL(`${base}/admin/#admin/security`);
    let card = await security(original.page);
    await expect(card.getByRole('checkbox')).not.toBeChecked();
    await card.getByRole('checkbox').check();
    await card.getByLabel('Management username', { exact: true }).fill('operator');
    await card
      .getByLabel('Management password', { exact: true })
      .fill('correct browser gate password');
    await save(card);
    await expect(
      card.getByLabel('New management password (optional)', { exact: true }),
    ).toHaveValue('');
    const outer = (await original.context.cookies()).find(
      (value) => value.name === 'solidmailer_management_access',
    );
    assert(outer?.httpOnly && outer.secure && outer.sameSite === 'Strict');
    const blocked = await open();
    const response = await blocked.context.request.get(`${base}/admin/`);
    assert.equal(response.status(), 401);
    assert(response.headers()['www-authenticate'].includes('solidMailer Management'));
    assert(!(await response.text()).includes('<div id="root">'));
    await blocked.page.goto(base);
    await expect(
      blocked.page.getByRole('heading', { name: 'Welcome back.', exact: true }),
    ).toBeVisible();
    const unlocked = await open({
      username: 'operator',
      password: 'correct browser gate password',
    });
    const leakedCredentials = [];
    unlocked.page.on('request', (request) => {
      if (!new URL(request.url()).pathname.startsWith('/admin/') && request.headers().authorization)
        leakedCredentials.push(new URL(request.url()).pathname);
    });
    await unlocked.page.goto(`${base}/admin`);
    await expect(unlocked.page).toHaveURL(`${base}/admin/`);
    // Passing the outer gate still leaves the account login in place.
    assert.equal(
      await unlocked.page.evaluate(async () => (await fetch('/api/admin/users')).status),
      401,
    );
    await login(unlocked.page);
    await expect(
      unlocked.page.getByRole('heading', { name: 'A clear view of your mail.', exact: true }),
    ).toBeVisible();
    assert.equal(
      await unlocked.page.evaluate(async () => (await fetch('/api/admin/users')).status),
      200,
    );
    card = await security(unlocked.page);
    await card
      .getByLabel('New management password (optional)', { exact: true })
      .fill('replacement browser gate password');
    await save(card);
    assert.equal(
      await original.page.evaluate(async () => (await fetch('/api/admin/users')).status),
      403,
    );
    // Let the panel's own API wrapper receive the same revoked-cookie response.
    await original.page.getByRole('link', { name: 'Mailboxes', exact: true }).click();
    await expect(
      original.page.getByRole('button', { name: 'Unlock management access', exact: true }),
    ).toBeVisible();
    assert.equal(
      await unlocked.page.evaluate(async () => (await fetch('/api/admin/users')).status),
      200,
    );
    assert.equal(
      await unlocked.page.evaluate(async () => (await fetch('/.well-known/jmap')).status),
      401,
    );
    const mailbox = await unlocked.context.newPage();
    await mailbox.goto(base);
    await login(mailbox, 'admin@example.test', fixture.adminPassword);
    assert.equal(
      await mailbox.evaluate(async () => (await fetch('/.well-known/jmap')).status),
      200,
    );
    assert.deepEqual(leakedCredentials, [], 'outer Basic credentials escaped their portal scope');
    await unlocked.page.screenshot({
      path: path.join(artifacts, 'management-access.png'),
      fullPage: true,
    });
    await card.getByRole('checkbox').uncheck();
    await save(card);
    await blocked.page.goto(base);
    await login(blocked.page, 'bob@example.test', fixture.userPassword);
    assert.equal(
      await blocked.page.evaluate(async () => (await fetch('/api/admin/users')).status),
      403,
    );
    assert.equal((await blocked.context.request.get(`${base}/admin/`)).status(), 200);
    const { page, context } = await open();
    await page.goto(base + '/admin/');
    await login(page);
    await page.getByRole('link', { name: 'Server settings', exact: true }).click();
    const settings = page
      .locator('section.card')
      .filter({ has: page.getByRole('heading', { name: 'Web interfaces' }) });
    const mode = settings.getByLabel('Administration panel');
    const mail = settings.getByLabel('Enable webmail on all sites');
    const review = settings.getByRole('button', { name: 'Review changes' });
    const modal = page.getByRole('dialog', { name: 'Confirm web access' });
    const password = modal.getByLabel('Administrator password');
    const apply = modal.getByRole('button', { name: 'Apply changes' });
    await expect(mode).toHaveValue('public');
    await expect(settings.getByLabel(/Allow administration on the management port/)).toBeChecked();
    await expect(mail).toBeChecked();
    await expect(settings.getByLabel('Enable REST API')).not.toBeChecked();
    await expect(review).toBeDisabled();
    await page.screenshot({ path: path.join(artifacts, 'web-interfaces.png') });
    for (const enabled of [false, true]) {
      await mail.setChecked(enabled);
      await review.click();
      await modal.getByLabel('I confirm these changes').check();
      if (!enabled) {
        await password.fill('wrong test password');
        await apply.click();
        await expect(modal.getByText('Check your current password')).toBeVisible();
        assert.equal((await context.request.get(base)).status(), 200);
      }
      await password.fill(fixture.operatorPassword);
      await apply.click();
      await expect(modal).toBeHidden();
      await expect(review).toBeDisabled();
      assert.equal((await context.request.get(base)).status(), enabled ? 200 : 404);
      assert.equal((await context.request.get(base + '/api/admin/me')).status(), 200);
    }
    await page.setViewportSize({ width: 375, height: 812 });
    await mode.selectOption('disabled');
    await review.click();
    await expect(modal.getByText('sudo solidmailer doctor --recover-panel')).toBeVisible();
    assert.equal(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= document.documentElement.clientWidth,
      ),
      true,
    );
    await page.screenshot({ path: path.join(artifacts, 'panel-disable-mobile.png') });
    await password.fill(fixture.operatorPassword);
    await modal.getByLabel('I have access to the server CLI').check();
    await apply.click();
    await expect(page.getByText('Web access changed. You have been signed out.')).toBeVisible();
    assert.equal((await context.request.get(base + '/admin/')).status(), 404);
    assert.equal((await context.request.get(base + '/api/admin/me')).status(), 404);
    assert.equal((await context.request.get(base)).status(), 200);
    assert.deepEqual(errors, []);
    console.log(
      'Optional management gate, account separation, credential scope, rotation and disable browser checks passed.',
    );
  } finally {
    for (const context of contexts) await context.close();
  }
}
