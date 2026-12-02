import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

const suffix = process.platform === 'win32' ? '.exe' : '';
const built = (name) => fileURLToPath(new URL('../pq-server/build/hardened/' + name + suffix, import.meta.url));
const executable = process.env.SWIFT_PQ_SERVER || built('swift-pq-server');
const tool = process.env.SWIFT_PQ_TOOL || built('rust/release/swift-pq-tool');
const options = { windowsHide: true, timeout: 7_000 };

async function freePort() {
  const socket = createServer().listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const { port } = socket.address();
  const closed = once(socket, 'close');
  socket.close();
  await closed;
  return port;
}

async function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const closed = once(child, 'exit');
  child.kill();
  await closed;
}

async function fixture() {
  const dir = await mkdtemp(join(tmpdir(), 'swift-pq-checkpoint-'));
  const key = join(dir, 'treasury.pub');
  const seed = join(dir, 'treasury.seed');
  execFileSync(tool, ['treasury', seed, key], options);
  return {
    dir,
    key,
    seed,
    pair(label) {
      const result = [join(dir, label + '.ledger.db'), join(dir, label + '.witness.db')];
      execFileSync(executable, ['init-local', ...result, key], options);
      return result;
    },
    clean() {
      return rm(dir, { recursive: true, force: true, maxRetries: 3 });
    },
  };
}

test('the checkpoint is served only by a validated ledger and witness pair', async () => {
  const f = await fixture();
  const children = [];
  try {
    const pair = f.pair('current');
    const origins = [];
    for (let i = 0; i < 2; i++) {
      const port = await freePort();
      const child = spawn(executable, ['serve-local', ...pair, f.key, String(port)], {
        windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
      });
      children.push(child);
      const started = await Promise.race([
        once(child.stdout, 'data').then(([message]) => String(message)),
        once(child, 'exit').then(([status]) => 'Exit ' + status),
      ]);
      assert.match(started, /SWIFT-PQ API listening/);
      origins.push('http://127.0.0.1:' + port);
    }
    const checkpoints = await Promise.all(origins.map(async (origin) => {
      const response = await fetch(origin + '/v2/checkpoint');
      assert.equal(response.status, 200);
      return response.json();
    }));
    assert.deepEqual(checkpoints[0], checkpoints[1]);
    assert.deepEqual(checkpoints[0], { seq: 0, root: checkpoints[0].root, history: '0'.repeat(64) });
    assert.match(checkpoints[0].root, /^[0-9a-f]{96}$/);
    const ledger = Buffer.from(await (await fetch(origins[0] + '/v2/ledger')).arrayBuffer());
    assert.equal(ledger.length, 88);
    assert.equal(ledger.subarray(8, 56).toString('hex'), checkpoints[0].root);
    assert.equal(ledger.subarray(56, 88).toString('hex'), checkpoints[0].history);

    const { network } = await (await fetch(origins[0] + '/v2/network')).json();
    const { publicKey } = ml_kem1024.keygen();
    const disposableRecipient = Buffer.concat([Buffer.from(network, 'hex'), Buffer.alloc(48, 1), publicKey]);
    const address = 'sw2_' + disposableRecipient.toString('base64url');
    const packetPath = join(f.dir, 'issuance.packet');
    execFileSync(tool, ['mint', f.seed, address, '1', packetPath], options);
    const packet = await readFile(packetPath);
    const submissions = await Promise.all(origins.map((origin) => fetch(origin + '/v2/transactions', {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: packet,
    })));
    assert.deepEqual(submissions.map(({ status }) => status).sort(), [200, 201]);
    assert.deepEqual(await submissions[0].json(), await submissions[1].json());
    const [first, second] = await Promise.all(origins.map(async (origin) => {
      const response = await fetch(origin + '/v2/checkpoint');
      assert.equal(response.status, 200);
      return response.json();
    }));
    assert.deepEqual(first, second);
    assert.equal(first.seq, 1);
    assert.notEqual(first.history, checkpoints[0].history);
  } finally {
    await Promise.all(children.map(stop));
    await f.clean();
  }
});

test('startup fails closed on an unrelated or missing witness and on incomplete schema', async () => {
  const f = await fixture();
  try {
    const [primary, witness] = f.pair('current');
    const [, unrelated] = f.pair('unrelated');
    const missing = join(f.dir, 'missing.witness.db');
    const port = String(await freePort());
    const rejected = (database, witnessPath) => {
      const result = spawnSync(executable, ['serve-local', database, witnessPath, f.key, port], { ...options, encoding: 'utf8' });
      assert.equal(result.error, undefined);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /Ledger validation failed/);
    };
    rejected(primary, unrelated);
    rejected(primary, missing);
    assert.equal(existsSync(missing), false);

    const disposable = new DatabaseSync(primary);
    try {
      disposable.exec('DROP TABLE nullifiers');
    } finally { disposable.close(); }
    rejected(primary, witness);
    const preserved = new DatabaseSync(primary, { readOnly: true });
    try {
      assert.equal(preserved.prepare("SELECT name FROM sqlite_master WHERE name='nullifiers'").get(), undefined);
    } finally { preserved.close(); }
  } finally { await f.clean(); }
});
