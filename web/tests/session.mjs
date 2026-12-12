import assert from 'node:assert/strict';
import path from 'node:path';
import { expect } from '@playwright/test';

export async function verifySessionRaces(browser, base, fixture, artifacts) {
  const failures = [];
  for (const status of [200, 401]) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', (error) => errors.push(error.message));
    let hold = false;
    let expire = false;
    let pending;
    const finished = new Set();
    page.on('requestfinished', (request) => finished.add(request));
    page.on('requestfailed', (request) => finished.add(request));
    await page.addInitScript(() => {
      const request = window.fetch.bind(window);
      // Aborting is best-effort. Still exercise a genuinely late profile
      // response, as when a response wins the race against cancellation.
      window.fetch = (input, options) =>
        request(input, input === '/api/me' ? { ...options, signal: undefined } : options);
    });
    await page.clock.install();
    await page.route(`${base}/api/me`, async (route) => {
      if (expire) {
        expire = false;
        return route.fulfill({
          status: 401,
          contentType: 'application/problem+json',
          body: JSON.stringify({ status: 401, message: 'Please sign in again.' }),
        });
      }
      if (!hold) return route.continue();
      hold = false;
      // Capture a genuine old-session response before the browser changes
      // its cookie. Holding delivery does not hold a server DB connection.
      const response = await route.fetch();
      assert.equal(response.status(), 200);
      assert.equal((await response.json()).email, 'admin@example.test');
      await new Promise((release) => {
        pending = { request: route.request(), release };
      });
      if (status === 200) return route.fulfill({ response });
      return route.fulfill({
        status: 401,
        contentType: 'application/problem+json',
        body: JSON.stringify({ status: 401, message: 'Please sign in again.' }),
      });
    });
    async function signIn(email, password) {
      await expect(page.getByRole('heading', { name: 'Welcome back.', exact: true })).toBeVisible();
      await page.getByLabel('Email address', { exact: true }).fill(email);
      await page.getByLabel('Password', { exact: true }).fill(password);
      await page.getByRole('button', { name: 'Sign in', exact: true }).click();
      await expect(page.locator('.rail .avatar')).toHaveAttribute('title', email);
      await expect(page.getByRole('heading', { name: 'Inbox', exact: true })).toBeVisible();
    }
    try {
      await page.goto(base);
      await signIn('admin@example.test', fixture.adminPassword);
      hold = true;
      // Exercise the real App background poll without waiting a real minute.
      await page.clock.fastForward(60000);
      await expect.poll(() => Boolean(pending)).toBe(true);
      await page.getByRole('button', { name: 'Sign out', exact: true }).click();
      await signIn('bob@example.test', fixture.userPassword);
      pending.release();
      await expect.poll(() => finished.has(pending.request)).toBe(true);
      await page.evaluate(
        () => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))),
      );
      assert.equal(
        await page.evaluate(async () => (await (await fetch('/api/me')).json()).email),
        'bob@example.test',
      );
      await expect(
        page.locator('.rail .avatar'),
        `a late ${status} changed the new session`,
      ).toHaveAttribute('title', 'bob@example.test');
      await expect(page.getByRole('link', { name: 'Admin', exact: true })).toHaveCount(0);
      // Current-session expiration must still work, including recovery from
      // an incorrect password while the login form stays mounted.
      expire = true;
      await page.clock.fastForward(60000);
      await expect(page.getByRole('heading', { name: 'Welcome back.', exact: true })).toBeVisible();
      await page.clock.fastForward(60000);
      await expect(page.getByRole('heading', { name: 'Welcome back.', exact: true })).toBeVisible();
      await page.getByLabel('Email address', { exact: true }).fill('bob@example.test');
      await page.getByLabel('Password', { exact: true }).fill(fixture.userPassword + '-incorrect');
      await page.getByRole('button', { name: 'Sign in', exact: true }).click();
      await expect(page.getByRole('alert')).toBeVisible();
      await signIn('bob@example.test', fixture.userPassword);
      assert.deepEqual(errors, []);
    } catch (error) {
      await page
        .screenshot({ path: path.join(artifacts, `session-${status}-failure.png`) })
        .catch(() => undefined);
      failures.push(error);
    } finally {
      pending?.release();
      await context.close();
    }
  }
  if (failures.length)
    throw new AggregateError(failures, 'Old session responses changed the current login');
  console.log(
    'Late old-session success and unauthorized responses cannot change the current login.',
  );
}
