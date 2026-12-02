import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'esbuild';

const root = new URL('../', import.meta.url);
const [outputPath, mode, fixturePath, ...extra] = process.argv.slice(2);
if (extra.length || (mode && (mode !== '--test-boundary' || !outputPath || !fixturePath))) {
  throw new Error('Usage: node scripts/build.mjs [output directory] [--test-boundary fixture.json]');
}
const output = outputPath ? pathToFileURL(resolve(outputPath) + sep) : new URL('dist/', root);
if (mode && output.href.toLowerCase() === new URL('dist/', root).href.toLowerCase()) {
  throw new Error('The boundary fixture needs a separate test output directory.');
}
const boundary = mode ? JSON.parse(await readFile(resolve(fixturePath), 'utf8')) : null;
if (mode && (!boundary || !/^[a-f0-9]{64}$/.test(boundary.network) || !/^[a-f0-9]{64}$/.test(boundary.history) ||
    !/^[a-f0-9]{96}$/.test(boundary.root) || boundary.seq !== 524_288 || boundary.leaves !== (1 << 20) - 1 ||
    !Array.isArray(boundary.frontier) || boundary.frontier.length !== 20 ||
    !boundary.frontier.every((node) => /^[a-f0-9]{96}$/.test(node)))) {
  throw new Error('Invalid depth-20 boundary fixture description.');
}
const wasmTarget = mode ? 'pq/target/boundary-wasm' : 'pq/target';
const chaff = process.env.SWIFT_CHAFF_ORIGIN || '';
if (chaff && (new URL(chaff).protocol !== 'https:' || new URL(chaff).origin !== chaff)) {
  throw new Error('SWIFT_CHAFF_ORIGIN must be an HTTPS origin without a trailing slash.');
}
const wasmPath = new URL(wasmTarget + '/wasm32-unknown-unknown/release/swift_pq.wasm', root);
const result = spawnSync('cargo', ['build', '--release', '--locked', '--target', 'wasm32-unknown-unknown',
  '--manifest-path', 'pq/Cargo.toml', '--target-dir', wasmTarget, '--lib',
  ...(boundary ? ['--features', 'test-boundary'] : [])], { cwd: root, stdio: 'inherit' });
if (result.error || result.status !== 0) throw new Error('Could not build the shared Rust wallet to WASM.', { cause: result.error });

async function bundle(entry, define) {
  return (await build({
    absWorkingDir: fileURLToPath(new URL('client/pq/', root)),
    entryPoints: [entry], write: false, bundle: true, minify: true, format: 'iife',
    platform: 'browser', target: ['es2022'], define,
  })).outputFiles[0].text;
}

const [html, styles, wasm] = await Promise.all([
  readFile(new URL('client/pq/index.html', root), 'utf8'),
  readFile(new URL('client/pq/styles.css', root), 'utf8'),
  readFile(wasmPath),
]);
const worker = await bundle('worker.js', {
  __WASM_BASE64__: JSON.stringify(wasm.toString('base64')), __SWIFT_BOUNDARY_FIXTURE__: JSON.stringify(boundary),
});
const makeApp = (source) => bundle('app.js', {
  __CHAFF_ORIGIN__: JSON.stringify(chaff), __WORKER_SOURCE__: JSON.stringify(source),
});
const [singleApp, tauriApp] = await Promise.all([makeApp(worker), makeApp('')]);
const inline = singleApp.replace(/<\/script/gi, '<\\/script');
const css = styles.replaceAll('\r\n', '\n');
const digest = (content) => "'sha256-" + createHash('sha256').update(content).digest('base64') + "'";
const csp = "default-src 'none'; script-src " + digest(inline) + " 'wasm-unsafe-eval'; style-src " +
  digest(css) + "; worker-src blob:; connect-src https: http://localhost:* http://127.0.0.1:* http://[::1]:*;" +
  " base-uri 'none'; form-action 'none'";
const localHtml = html.replace('<!-- STYLE -->', '<meta http-equiv="Content-Security-Policy" content="' + csp + '">\n<style>' + css + '</style>')
  .replace('<!-- SCRIPT -->', () => '<script>' + inline + '</script>');
const tauriHtml = html.replace('<!-- STYLE -->', '<link rel="stylesheet" href="./wallet.css">')
  .replace('<!-- SCRIPT -->', '<script src="./wallet.js" defer></script>');
await mkdir(new URL('tauri/', output), { recursive: true });
await Promise.all([
  writeFile(new URL('swift-wallet.html', output), localHtml),
  writeFile(new URL('tauri/index.html', output), tauriHtml),
  writeFile(new URL('tauri/wallet.css', output), css),
  writeFile(new URL('tauri/wallet.js', output), tauriApp),
  writeFile(new URL('tauri/wallet-worker.js', output), worker),
]);
console.log('Built SWIFT-PQ HTML and Tauri assets in ' + fileURLToPath(output));
