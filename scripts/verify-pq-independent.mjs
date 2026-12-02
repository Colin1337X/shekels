import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer as createHttp } from 'node:http';
import { createServer as reserve } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

const suffix = process.platform === 'win32' ? '.exe' : '';
const built = (name) => fileURLToPath(new URL('../pq-server/build/hardened/' + name + suffix, import.meta.url));
const executable = process.env.SWIFT_PQ_SERVER || built('swift-pq-server');
const tool = process.env.SWIFT_PQ_TOOL || built('rust/release/swift-pq-tool');
const options = { windowsHide: true, timeout: 10_000 };
const command = promisify(execFile);

async function port() {
  const server = reserve().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port: number } = server.address();
  const closed = once(server, 'close');
  server.close();
  await closed;
  return number;
}

async function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const closed = once(child, 'exit');
  child.kill();
  await closed;
}

async function start(args, banner, env, children) {
  const child = spawn(executable, args, { ...options, env, stdio: ['ignore', 'pipe', 'pipe'] });
  children.push(child);
  let errors = '';
  child.stderr.on('data', (chunk) => { errors += chunk; });
  const message = await Promise.race([
    once(child.stdout, 'data').then(([chunk]) => chunk.toString()),
    once(child, 'exit').then(([code]) => 'Exit ' + code + ': ' + errors),
  ]);
  assert.match(message, banner);
  return child;
}

async function fixture() {
  const directory = await mkdtemp(join(tmpdir(), 'swift-pq-independent-'));
  const authorityDir = join(directory, 'authority');
  await mkdir(authorityDir);
  const treasurySeed = join(directory, 'treasury.seed');
  const treasuryKey = join(directory, 'treasury.pub');
  const signer = join(authorityDir, 'witness.seed');
  const pin = join(authorityDir, 'witness.pub');
  const token = join(directory, 'writer.token');
  const authorityDb = join(authorityDir, 'authority.db');
  execFileSync(tool, ['treasury', treasurySeed, treasuryKey], options);
  execFileSync(tool, ['treasury', signer, pin], options);
  await writeFile(token, randomBytes(32), { flag: 'wx', mode: 0o600 });
  return {
    directory, authorityDb, signer, token, treasurySeed, treasuryKey,
    remote(number) {
      return { ...process.env, SWIFT_WITNESS_HOST: '127.0.0.1', SWIFT_WITNESS_PORT: String(number),
        SWIFT_WITNESS_PUBLIC_KEY: pin, SWIFT_WITNESS_WRITER_TOKEN: token };
    },
    pair(name) { return [join(directory, name + '.db'), join(directory, name + '.witness.db')]; },
    async clean() { await rm(directory, { recursive: true, force: true, maxRetries: 3 }); },
  };
}

test('the independent authority rejects a restored local pair and a lost response recovers exactly once', async () => {
  const f = await fixture();
  const processes = [];
  let relay;
  let dropped = false;
  try {
    const network = randomBytes(32).toString('hex');
    const authorityPort = await port();
    execFileSync(executable, ['witness-init', f.authorityDb, network], options);
    await start(['witness-serve', f.authorityDb, f.signer, f.token, String(authorityPort)],
      /SWIFT-PQ witness listening/, process.env, processes);
    relay = createHttp(async (req, res) => {
      try {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const packet = Buffer.concat(chunks);
        const upstream = await fetch('http://127.0.0.1:' + authorityPort + req.url, {
          method: 'POST', body: packet, headers: { 'Content-Type': 'application/octet-stream' },
        });
        const body = Buffer.from(await upstream.arrayBuffer());
        if (packet[0] === 1 && upstream.ok && !dropped) {
          // Simulate only a lost response after the legitimate witness write committed.
          dropped = true;
          res.destroy();
          return;
        }
        res.writeHead(upstream.status, { 'Content-Length': body.length });
        res.end(body);
      } catch {
        res.destroy();
      }
    }).listen(0, '127.0.0.1');
    await once(relay, 'listening');
    const env = f.remote(relay.address().port);
    const pair = f.pair('ledger');
    const snapshot = f.pair('old-copy');
    await command(executable, ['init', ...pair, f.treasuryKey], { ...options, env });
    await Promise.all(pair.map((file, i) => copyFile(file, snapshot[i])));
    const ledgerPort = await port();
    const ledgerArgs = ['serve', ...pair, f.treasuryKey, String(ledgerPort)];
    const ledger = await start(ledgerArgs, /SWIFT-PQ API listening/, env, processes);
    const origin = 'http://127.0.0.1:' + ledgerPort;
    assert.equal((await (await fetch(origin + '/v2/checkpoint')).json()).seq, 0);
    const { publicKey } = ml_kem1024.keygen();
    const address = 'sw2_' + Buffer.concat([Buffer.from(network, 'hex'), Buffer.alloc(48, 1), publicKey]).toString('base64url');
    const packetPath = join(f.directory, 'synthetic-issuance.packet');
    execFileSync(tool, ['mint', f.treasurySeed, address, '1', packetPath], options);
    const packet = await readFile(packetPath);
    const send = () => fetch(origin + '/v2/transactions', {
      method: 'POST', body: packet, headers: { 'Content-Type': 'application/octet-stream' },
    });

    assert.equal((await send()).status, 503);
    assert.equal(dropped, true);
    assert.equal((await fetch(origin + '/v2/checkpoint')).status, 503);
    const stalePort = String(await port());
    for (const mode of ['serve', 'serve-local']) {
      await assert.rejects(command(executable, [mode, ...snapshot, f.treasuryKey, stalePort], { ...options, env }), {
        code: 1, stderr: /Ledger validation failed/,
      });
    }

    await stop(ledger);
    await start(ledgerArgs, /SWIFT-PQ API listening/, env, processes);
    const recovered = await fetch(origin + '/v2/checkpoint');
    assert.equal(recovered.status, 200);
    assert.equal((await recovered.json()).seq, 1);
    const repeated = await send();
    assert.equal(repeated.status, 200);
    assert.equal((await repeated.json()).seq, 1);
  } finally {
    await Promise.all(processes.map(stop));
    if (relay?.listening) {
      const closed = once(relay, 'close');
      relay.close();
      relay.closeAllConnections();
      await closed;
    }
    await f.clean();
  }
});

test('the exact former local schema can activate against an independently provisioned matching authority', async () => {
  const f = await fixture();
  const processes = [];
  try {
    const pair = f.pair('former');
    execFileSync(executable, ['init-local', ...pair, f.treasuryKey], options);
    const source = new DatabaseSync(pair[0]);
    const previous = new DatabaseSync(pair[1]);
    let network;
    try {
      network = Buffer.from(source.prepare('SELECT network FROM metadata').get().network).toString('hex');
      source.exec('DROP TABLE pending');
      previous.exec('ALTER TABLE checkpoint DROP COLUMN authority');
    } finally {
      previous.close();
      source.close();
    }
    const priorPort = await port();
    const local = await start(['serve-local', ...pair, f.treasuryKey, String(priorPort)],
      /SWIFT-PQ API listening/, process.env, processes);
    assert.equal((await (await fetch('http://127.0.0.1:' + priorPort + '/v2/checkpoint')).json()).seq, 0);
    await stop(local);

    const authorityPort = await port();
    execFileSync(executable, ['witness-init', f.authorityDb, network], options);
    await start(['witness-serve', f.authorityDb, f.signer, f.token, String(authorityPort)],
      /SWIFT-PQ witness listening/, process.env, processes);
    const env = f.remote(authorityPort);
    execFileSync(executable, ['activate', ...pair, f.treasuryKey], { ...options, env });
    const strictPort = await port();
    await start(['serve', ...pair, f.treasuryKey, String(strictPort)], /SWIFT-PQ API listening/, env, processes);
    assert.equal((await (await fetch('http://127.0.0.1:' + strictPort + '/v2/checkpoint')).json()).seq, 0);
  } finally {
    await Promise.all(processes.map(stop));
    await f.clean();
  }
});
