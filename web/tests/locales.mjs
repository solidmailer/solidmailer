import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync, readdirSync } from 'node:fs';
import { parseSync } from 'vite';
import { translate } from '../scripts/locales.mjs';
test('web copy is translatable without changing operation identifiers', () => {
  const source =
    "const x=<button value='Save' title='Save' onClick={()=>api('/api/save')}>Save</button>";
  const result = translate('button.tsx', source, { Save: 'Example' });
  assert.equal(
    result,
    'const x=<button value=\'Save\' title={"Example"} onClick={()=>api(\'/api/save\')}>{"Example"}</button>',
  );
  const msg = 'notify(`Sent ${n} to ${name}`)';
  assert.equal(
    translate('message.ts', msg, { 'Sent {0} to {1}': '{1} received {0}' }),
    'notify((""+(name)+" received "+(n)+""))',
  );
  assert.throws(() => translate('message.ts', msg, { 'Sent {0} to {1}': '{0}' }), /placeholders/);
});
test('all webmail, management and setup components parse with substituted messages', () => {
  const en = JSON.parse(readFileSync('locales/en.json', 'utf8'));
  for (const key of [
    'Mailboxes',
    'Calendar',
    'New message',
    'Create my server',
    'Name your server',
    'Server settings',
    'Monitoring',
    'Save draft',
  ])
    assert.ok(en[key], key);
  const sample = Object.fromEntries(Object.keys(en).map((k) => [k, '[Test] ' + k]));
  for (const file of readdirSync('src').filter((x) => /(?<!\.d)\.tsx?$/.test(x))) {
    const src = readFileSync('src/' + file, 'utf8');
    const output = translate(file, src, sample);
    const parsed = parseSync(file, output);
    assert.equal(parsed.errors.length, 0, file + ' ' + parsed.errors[0]?.message);
  }
});
