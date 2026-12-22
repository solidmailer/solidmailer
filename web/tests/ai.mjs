import { expect } from '@playwright/test';
import path from 'node:path';
import assert from 'node:assert/strict';

export async function aiSettings(page, artifacts) {
  await page.getByRole('link', { name: 'Integrations', exact: true }).click();
  await page.getByRole('link', { name: 'Configure AI' }).click();
  const enabled = page.getByLabel('Enable AI', { exact: true });
  await expect(enabled).not.toBeChecked();
  const local = page.getByLabel('Local Ollama only');
  await expect(local).toBeChecked();
  await local.uncheck();
  await enabled.check();
  for (const [task, provider] of [
    ['Check for phishing', 'ollama'],
    ['Summarize', 'openai'],
    ['Translate', 'gemini'],
    ['Draft a reply', 'anthropic'],
  ]) {
    await page.getByLabel(task, { exact: true }).selectOption(provider);
    await page.getByLabel('Model ID · ' + task, { exact: true }).fill('test-' + provider);
  }
  for (const vendor of ['OpenAI', 'Anthropic Claude', 'Google Gemini']) {
    await page.getByLabel(vendor + ' API key').fill('browser-fixture-only');
  }
  await page.getByText('Privacy and access', { exact: true }).click();
  await page.getByLabel('Allowed domains or mailboxes').fill('example.test');
  await page.getByRole('button', { name: 'Save AI settings' }).click();
  await expect(page.getByText('AI settings saved.')).toBeVisible();
  await expect(page.getByLabel('OpenAI API key')).toHaveValue('');
  await expect(page.getByLabel('Model ID · Translate')).toHaveValue('test-gemini');
  await page.screenshot({ path: path.join(artifacts, 'ai-settings.png') });
  await page.setViewportSize({ width: 375, height: 840 });
  await expect
    .poll(() => page.locator('.ai-policy').evaluate((el) => el.scrollWidth - el.clientWidth))
    .toBeLessThan(3);
  await page.screenshot({ path: path.join(artifacts, 'ai-settings-mobile.png') });
  await page.setViewportSize({ width: 1440, height: 1000 });
}
export async function mailAssistant(page, artifacts) {
  const ai = page.getByLabel('AI assistant', { exact: true });
  const pattern = '**/api/mail/ai/*';
  const actions = [];
  await page.route(pattern, async (r) => {
    if (r.request().method() === 'GET') return r.continue();
    const input = r.request().postDataJSON();
    assert(input.revision);
    actions.push(input.task);
    const response = { messages: 1, truncated: false };
    if (input.task === 'phishing')
      response.risk = { risk: 'high', signals: ['credentials'], provider: 'ollama' };
    if (input.task === 'summary') response.text = '<b>Review</b>';
    if (input.task === 'translation') {
      assert.equal(input.language, 'German');
      response.text = 'Guten Tag';
    }
    if (input.task === 'reply') {
      assert.equal(input.notes, 'Confirm');
      response.text = 'Thank you for your message.';
    }
    await r.fulfill({ json: response });
  });
  const click = (name) => page.getByRole('button', { name, exact: true }).click();
  await ai.selectOption('phishing');
  await click('Check for phishing');
  await expect(page.getByText('High phishing risk')).toBeVisible();
  await ai.selectOption('summary');
  await click('Summarize');
  await expect(page.locator('.ai-review pre')).toHaveText('<b>Review</b>');
  await expect(page.locator('.ai-review b')).toHaveCount(0);
  await ai.selectOption('translation');
  await page.getByLabel('Translate into').fill('German');
  await click('Translate');
  await expect(page.locator('.ai-review pre')).toHaveText('Guten Tag');
  await ai.selectOption('reply');
  await page.getByLabel('Reply notes for the model (optional)').fill('Confirm');
  await click('Draft a reply');
  await expect(page.locator('.ai-review pre')).toHaveText('Thank you for your message.');
  await page.screenshot({ path: path.join(artifacts, 'ai-webmail.png') });
  await click('Open in reply editor');
  const dialog = page.getByRole('dialog', { name: 'Reply', exact: true });
  await expect(dialog.getByLabel('Message', { exact: true })).toHaveValue(
    'Thank you for your message.',
  );
  await expect(dialog.getByLabel('To', { exact: true })).toHaveValue('team@remote.example');
  page.once('dialog', (d) => d.accept());
  await dialog.getByLabel('Close dialog').click();
  await expect(dialog).not.toBeVisible();
  assert.deepEqual(actions, ['phishing', 'summary', 'translation', 'reply']);
  await ai.selectOption('');
  await page.unroute(pattern);
}
