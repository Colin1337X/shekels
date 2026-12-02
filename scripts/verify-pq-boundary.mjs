import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

const extension = process.platform === 'win32' ? '.exe' : '';
const build = (name) => fileURLToPath(new URL('../pq-server/build/hardened/' + name + extension, import.meta.url));
const server = process.env.SWIFT_PQ_SERVER || build('swift-pq-server');
const fixture = process.env.SWIFT_PQ_BOUNDARY_FIXTURE || build('swift-pq-boundary-fixture');
const tool = process.env.SWIFT_PQ_TOOL || build('rust/release/swift-pq-tool');
const options = { windowsHide: true, timeout: 10_000 };

async function reservePort() {
  const socket = createServer().listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const { port } = socket.address();
  const closed = once(socket, 'close');
  socket.close();
  await closed;
  return String(port);
}

async function start(exe, args, env, children, banner) {
  const child = spawn(exe, args, { windowsHide: true, env, stdio: ['ignore', 'pipe', 'pipe'] });
  children.push(child);
  let errors = '';
  child.stderr.on('data', (data) => { errors += data; });
  const first = await Promise.race([
    once(child.stdout, 'data').then(([data]) => String(data)),
    once(child, 'exit').then(([code]) => `Exit ${code}: ${errors}`),
  ]);
  assert.match(first, banner);
}

async function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const stopped = once(child, 'exit');
  child.kill();
  await stopped;
}

function pagePackets(page, tip, count) {
  assert.equal(page.readUInt32LE(0), tip);
  assert.equal(page.readUInt32LE(4), count);
  const packets = [];
  let offset = 88;
  for (let i = 0; i < count; i++) {
    const length = page.readUInt32LE(offset);
    packets.push(page.subarray(offset + 4, offset + 4 + length));
    offset += 4 + length;
  }
  assert.equal(offset, page.length);
  return packets;
}

test('the optional fixture serves witnessed real packets across the exact depth-20 boundary', async (context) => {
  const directory = await mkdtemp(join(tmpdir(), 'swift-pq-boundary-'));
  const path = (name) => join(directory, name);
  const children = [];
  try {
    const network = randomBytes(32).toString('hex');
    const startHead = JSON.parse(execFileSync(fixture, ['describe', network, path('frontier')], options));
    const { seq, leaves, root, history, frontier } = startHead;
    assert.equal(startHead.network, network);
    assert.equal(seq, 2 ** 19);
    assert.equal(leaves, 2 ** 20 - 1);
    assert.equal(frontier.length, 20);
    assert.deepEqual(await readFile(path('frontier')), Buffer.concat(frontier.map((digest) => Buffer.from(digest, 'hex'))));

    execFileSync(tool, ['treasury', path('treasury.seed'), path('treasury.pub')], options);
    execFileSync(tool, ['treasury', path('authority.seed'), path('authority.pub')], options);
    await writeFile(path('token'), randomBytes(32), { flag: 'wx', mode: 0o600 });
    execFileSync(server, ['witness-init', path('authority.db'), network, String(seq), String(leaves), root, history], options);
    const witnessPort = await reservePort();
    await start(server, ['witness-serve', path('authority.db'), path('authority.seed'), path('token'), witnessPort],
      process.env, children, /SWIFT-PQ witness listening/);
    const env = { ...process.env, SWIFT_WITNESS_HOST: '127.0.0.1', SWIFT_WITNESS_PORT: witnessPort,
      SWIFT_WITNESS_PUBLIC_KEY: path('authority.pub'), SWIFT_WITNESS_WRITER_TOKEN: path('token') };
    const args = [path('ledger.db'), path('witness.db'), path('treasury.pub')];
    execFileSync(fixture, ['init', ...args, network, root, history, path('frontier')], { ...options, env });
    const ledgerPort = await reservePort();
    assert.throws(() => execFileSync(server, ['serve', ...args, ledgerPort], { ...options, env, stdio: 'pipe', encoding: 'utf8' }),
      { status: 1, stderr: /Ledger validation failed/ });
    await start(fixture, ['serve', ...args, ledgerPort], env, children, /SWIFT-PQ API listening/);
    const origin = 'http://127.0.0.1:' + ledgerPort;
    const checkpoint = () => fetch(origin + '/v2/checkpoint').then((response) => response.json());
    const page = async (after) => {
      const response = await fetch(origin + '/v2/ledger?after=' + after);
      assert.equal(response.status, 200);
      return Buffer.from(await response.arrayBuffer());
    };
    assert.deepEqual(await checkpoint(), { seq, root, history });
    assert.deepEqual(pagePackets(await page(seq), seq, 0), []);
    assert.equal((await fetch(origin + '/v2/ledger?after=' + (seq - 1))).status, 503);

    const { publicKey } = ml_kem1024.keygen();
    const address = 'sw2_' + Buffer.concat([Buffer.from(network, 'hex'), Buffer.alloc(48, 1), publicKey]).toString('base64url');
    const packetCount = Number(process.env.SWIFT_BOUNDARY_STREAM_COUNT ?? 5);
    assert.ok(Number.isSafeInteger(packetCount) && packetCount >= 5 && packetCount <= 4096,
      'SWIFT_BOUNDARY_STREAM_COUNT must be an integer from 5 through 4096');
    const minted = [];
    const writesStarted = performance.now();
    for (let i = 0; i < packetCount; i++) {
      const packetPath = path(`mint-${i}.packet`);
      execFileSync(tool, ['mint', path('treasury.seed'), address, '1', packetPath], options);
      const packet = await readFile(packetPath);
      const response = await fetch(origin + '/v2/transactions', {
        method: 'POST', body: packet, headers: { 'Content-Type': 'application/octet-stream' },
      });
      assert.equal(response.status, 201);
      assert.equal((await response.json()).seq, seq + i + 1);
      minted.push(packet);
    }
    const writeMs = performance.now() - writesStarted;
    const final = await checkpoint();
    assert.notEqual(final.root, root);
    assert.notEqual(final.history, history);
    const readStarted = performance.now();
    let bodyBytes = 0;
    for (let i = 0; i < packetCount; i += 4) {
      const packets = minted.slice(i, i + 4);
      const body = await page(seq + i);
      assert.deepEqual(pagePackets(body, seq + packetCount, packets.length), packets);
      assert.equal(body.subarray(8, 56).toString('hex'), final.root);
      assert.equal(body.subarray(56, 88).toString('hex'), final.history);
      bodyBytes += body.length;
    }
    const readMs = performance.now() - readStarted;
    context.diagnostic(`${packetCount} signed mints and witnessed writes in ${writeMs.toFixed(0)} ms`);
    context.diagnostic(`${Math.ceil(packetCount / 4)} ledger pages totaling ${bodyBytes} bytes in ${readMs.toFixed(0)} ms`);
  } finally {
    await Promise.all(children.map(stop));
    await rm(directory, { recursive: true, force: true, maxRetries: 3 });
  }
});
