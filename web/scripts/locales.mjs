// English source strings are stable keys. Translate at build time, never ship two catalogs.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseSync } from 'vite';
const attributes = new Set([
  'label',
  'title',
  'aria-label',
  'help',
  'placeholder',
  'submit',
  'alt',
  'description',
  'empty',
  'labels',
  'names',
]);
export function translate(id, code, catalog = {}, messages = new Set()) {
  const edits = [];
  const parsed = parseSync(id, code);
  if (parsed.errors.length) throw Error(id + ' ' + parsed.errors[0].message);
  function visit(node, display = false, attr = false) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      node.forEach((v) => visit(v, display));
      return;
    }
    const kind = node.type;
    if (
      kind === 'Literal' &&
      code
        .slice(Math.max(0, node.start - 20), node.start)
        .trimEnd()
        .endsWith('/*i18n*/')
    )
      display = true;
    if (kind === 'JSXText' || (kind === 'Literal' && display && typeof node.value === 'string')) {
      const value = node.value;
      const key = value.trim().replace(/\s+/g, ' ');
      if (!/[a-zA-Z]/.test(key)) return;
      messages.add(key);
      if (!Object.hasOwn(catalog, key) || catalog[key] === key) return;
      const replacement = JSON.stringify(value.replace(value.trim(), () => catalog[key]));
      edits.push([
        node.start,
        node.end,
        attr || kind === 'JSXText' ? '{' + replacement + '}' : replacement,
      ]);
      return;
    }
    if (kind === 'ObjectExpression' && display) {
      for (const prop of node.properties) visit(prop.value, true);
      return;
    }
    if (kind === 'BinaryExpression' && node.operator === '+' && display) {
      visit(node.left, true);
      visit(node.right, true);
      return;
    }
    if (kind === 'JSXAttribute') {
      visit(node.value, attributes.has(node.name.name), true);
      return;
    }
    if (kind === 'JSXExpressionContainer') {
      visit(node.expression, display);
      return;
    }
    if (kind === 'ConditionalExpression') {
      visit(node.test);
      visit(node.consequent, display);
      visit(node.alternate, display);
      return;
    }
    if (kind === 'LogicalExpression') {
      visit(node.left);
      visit(node.right, display);
      return;
    }
    if (kind === 'TemplateLiteral' && display) {
      const key = node.quasis
        .map((q, i) => q.value.cooked + (i < node.expressions.length ? '{' + i + '}' : ''))
        .join('');
      if (!/[a-zA-Z]/.test(key)) return;
      messages.add(key);
      if (!Object.hasOwn(catalog, key) || catalog[key] === key) return;
      const expected = node.expressions.map((_, i) => '{' + i + '}').sort();
      const actual = (catalog[key].match(/\{\d+\}/g) || []).sort();
      if (JSON.stringify(expected) !== JSON.stringify(actual))
        throw Error('Check placeholders in ' + key);
      const tokens = catalog[key].split(/(\{\d+\})/);
      const parts = tokens.map((t, i) =>
        i % 2
          ? '(' +
            code.slice(
              node.expressions[+t.slice(1, -1)].start,
              node.expressions[+t.slice(1, -1)].end,
            ) +
            ')'
          : JSON.stringify(t),
      );
      edits.push([node.start, node.end, '(' + parts.join('+') + ')']);
      return;
    }
    if (kind === 'CallExpression' || kind === 'NewExpression') {
      const name = node.callee?.name || node.callee?.property?.name;
      visit(node.callee);
      node.arguments.forEach((v, i) =>
        visit(
          v,
          (name === 'act' && i === 1) ||
            (i === 0 &&
              [
                'textLabel',
                'notify',
                'sent',
                'setBusy',
                'setAutomatic',
                'setError',
                'setMessage',
                'confirm',
                'prompt',
                'alert',
                'Error',
                'RequestError',
              ].includes(name)),
        ),
      );
      return;
    }
    for (const [k, v] of Object.entries(node))
      if (v && typeof v === 'object')
        visit(
          v,
          k === 'children' ||
            (kind === 'AssignmentPattern' &&
              k === 'right' &&
              ['submit', 'children', 'title'].includes(node.left.name)),
        );
  }
  visit(parsed.program);
  for (const [a, b, replacement] of edits.sort((a, b) => b[0] - a[0]))
    code = code.slice(0, a) + replacement + code.slice(b);
  return code;
}
export function localePlugin() {
  const lang = process.env.SOLIDMAILER_LOCALE || 'en';
  if (!/^[a-z]{2,3}(-[A-Za-z0-9]+)*$/.test(lang)) throw Error('Invalid locale');
  const catalog = JSON.parse(readFileSync('locales/' + lang + '.json', 'utf8'));
  return {
    name: 'web-locale',
    enforce: 'pre',
    transform(code, id) {
      if (lang !== 'en' && /\/src\/[^/]+(?<!\.d)\.tsx?$/.test(id))
        return translate(id, code, catalog);
    },
    transformIndexHtml(html) {
      return html.replace('lang="en"', 'lang="' + lang + '"');
    },
  };
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const keys = new Set();
  for (const file of readdirSync('src').filter((f) => /(?<!\.d)\.tsx?$/.test(f)))
    translate(file, readFileSync('src/' + file, 'utf8'), {}, keys);
  const output =
    JSON.stringify(Object.fromEntries([...keys].sort().map((k) => [k, k])), null, 2) + '\n';
  if (process.argv.includes('--check')) {
    if (output !== readFileSync('locales/en.json', 'utf8'))
      throw Error('Update the English catalog with pnpm messages');
  } else writeFileSync('locales/en.json', output);
}
