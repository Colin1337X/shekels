import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'esbuild';

const apiOrigins = 'https: http://localhost:* http://127.0.0.1:* http://[::1]:*';
const chaff = process.env.SWIFT_CHAFF_ORIGIN || '';
if (chaff && (new URL(chaff).protocol !== 'https:' || new URL(chaff).origin !== chaff)) {
  throw new Error('SWIFT_CHAFF_ORIGIN must be an HTTPS origin with no trailing slash.');
}
const root = new URL('../', import.meta.url);
const [outputPath, ...extra] = process.argv.slice(2);
if (extra.length) throw new Error('Usage: node scripts/build.mjs [output directory]');
const output = outputPath ? pathToFileURL(resolve(outputPath) + sep) : new URL('dist-legacy/', root);
const html = await readFile(new URL('client/index.html', root), 'utf8');
const css = (await readFile(new URL('client/styles.css', root), 'utf8')).replaceAll('\r\n', '\n');
const js = (await build({
  absWorkingDir: fileURLToPath(new URL('client/', root)),
  entryPoints: ['app.js'],
  write: false,
  bundle: true,
  minify: true,
  format: 'iife',
  platform: 'browser',
  target: ['es2022'],
  define: { __CHAFF_ORIGIN__: JSON.stringify(chaff) },
})).outputFiles[0].text;
const inline = js.replace(/<\/script/gi, '<\\/script');
const digest = (text) => "'sha256-" + createHash('sha256').update(text).digest('base64') + "'";
const csp = `default-src 'none'; script-src ${digest(inline)}; style-src ${digest(css)}; connect-src ${apiOrigins}; base-uri 'none'; form-action 'none'`;
const fileHtml = html.replace('<!-- STYLE -->', `<meta http-equiv="Content-Security-Policy" content="${csp}">\n<style>${css}</style>`)
  .replace('<!-- SCRIPT -->', () => '<script>' + inline + '</script>');
const tauriHtml = html.replace('<!-- STYLE -->', '<link rel="stylesheet" href="./wallet.css">')
  .replace('<!-- SCRIPT -->', '<script src="./wallet.js" defer></script>');
await mkdir(new URL('tauri/', output), { recursive: true });
await Promise.all([
  writeFile(new URL('swift-wallet.html', output), fileHtml),
  writeFile(new URL('tauri/index.html', output), tauriHtml),
  writeFile(new URL('tauri/wallet.css', output), css),
  writeFile(new URL('tauri/wallet.js', output), js),
]);
console.log('Built wallet HTML and Tauri assets in ' + fileURLToPath(output));
