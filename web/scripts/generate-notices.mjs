import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const report = JSON.parse(
  execFileSync('pnpm', ['licenses', 'list', '--prod', '--json'], { cwd: root, encoding: 'utf8' }),
);
const entries = Object.values(report)
  .flat()
  .map((entry) => ({ name: entry.name, directory: entry.paths[0] }));
// Vite's small module-preload runtime is included in the generated application.
entries.push({ name: 'vite', directory: path.join(root, 'node_modules/vite') });
entries.sort((a, b) => a.name.localeCompare(b.name));
let output = 'solidMailer browser application — third-party notices\n\n';
output += 'The application is AGPL-3.0-or-later. Dependencies retain their original licenses.\n';
output += 'Production dependencies and the bundled Vite preload helper are listed below.\n';
for (const entry of entries) {
  const directory = fs.realpathSync(entry.directory);
  if (!directory.startsWith(fs.realpathSync(path.join(root, 'node_modules')) + path.sep))
    throw new Error('Unexpected dependency path');
  const metadata = JSON.parse(fs.readFileSync(path.join(directory, 'package.json'), 'utf8'));
  output += `\n${metadata.name} ${metadata.version}\nLicense: ${metadata.license}\n`;
  const licenses = fs
    .readdirSync(directory)
    .filter((name) => /^(licen[cs]e|copying|notice)(?:$|[.-])/i.test(name));
  if (!licenses.length) throw new Error(`Missing license text: ${entry.name}`);
  for (const name of licenses.sort()) {
    const source = fs.realpathSync(path.join(directory, name));
    if (!source.startsWith(directory + path.sep) || !fs.statSync(source).isFile())
      throw new Error('Unexpected license file');
    output += `\n${name}\n${fs.readFileSync(source, 'utf8')}\n`;
  }
}
output =
  output
    .split(/\r?\n/)
    .map((line) => line.trimEnd())
    .join('\n')
    .trimEnd() + '\n';
if (output.includes(root)) throw new Error('Development path in generated notices');
fs.writeFileSync(path.join(root, 'THIRD-PARTY-NOTICES.txt'), output);
console.log(`Generated browser notices for ${entries.length} dependencies.`);
