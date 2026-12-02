import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { copyFile, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { closeSync, openSync } from 'node:fs';
import { walletEngine } from './pq-wallet-engine.mjs';

const path = (suffix) => fileURLToPath(new URL('../' + suffix, import.meta.url));
const ext = process.platform === 'win32' ? '.exe' : '';
const executable = process.env.SWIFT_PQ_SERVER || path('pq-server/build/hardened/swift-pq-server' + ext);
const tool = process.env.SWIFT_PQ_TOOL || path('pq-server/build/hardened/rust/release/swift-pq-tool' + ext);
const wasm = await WebAssembly.compile(await readFile(path('pq/target/wasm32-unknown-unknown/release/swift_pq.wasm')));
const password = 'synthetic private wallet password';

const engine = () => walletEngine(wasm);

async function port() {
  const reserve = createServer().listen(0, '127.0.0.1');
  await once(reserve, 'listening');
  const { port } = reserve.address();
  const closed = once(reserve, 'close');
  reserve.close();
  await closed;
  return port;
}

const directory = await mkdtemp(join(tmpdir(), 'swift-shkl-synthetic-'));
const seed = join(directory, 'treasury.seed');
const key = join(directory, 'treasury.pub');
const database = join(directory, 'synthetic.db');
const witness = join(directory, 'witness.db');
const localPort = process.argv[2] ? Number(process.argv[2]) : await port();
assert.ok(Number.isInteger(localPort) && localPort > 1024 && localPort <= 65535);
const origin = 'http://127.0.0.1:' + localPort;
execFileSync(tool, ['treasury', seed, key], { windowsHide: true });
execFileSync(executable, ['init-local', database, witness, key], { windowsHide: true });
const treasury = await readFile(key);
const instance = join(directory, 'swift-pq-server' + ext);
await copyFile(executable, instance);
const fd = openSync(join(directory, 'server.log'), 'wx', 0o600);
const server = spawn(instance, ['serve-local', database, witness, key, String(localPort)], {
  detached: true, stdio: ['ignore', fd, fd], windowsHide: true,
});
let startupError;
server.once('error', (error) => { startupError = error; });
closeSync(fd);
try {
  let metadata;
  for (let i = 0; i < 40 && !metadata; i++) {
    if (startupError) throw startupError;
    if (server.exitCode !== null) throw new Error('The local fixture process exited.');
    try {
      const response = await fetch(origin + '/v2/network');
      if (response.ok) metadata = await response.json();
    } catch { /* Wait for loopback startup. */ }
    if (!metadata) await setTimeout(100);
  }
  assert.match(metadata?.network ?? '', /^[a-f0-9]{64}$/);
  assert.equal(metadata.treasury, treasury.toString('hex'));
  const networkPin = 'sw2pin:' + metadata.network + ':' + createHash('sha256').update(treasury).digest('hex');
  const wallet = await Promise.all([engine(), engine(), engine()]);
  const addresses = wallet.map((rpc) => rpc({ op: 'create', origin, network: metadata.network,
    treasury: metadata.treasury, password, pin: networkPin }).address);
  const log = [];
  async function submit(packet, description) {
    const response = await fetch(origin + '/v2/transactions', {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: packet,
    });
    assert.equal(response.status, 201);
    log.push({ ...description, ...await response.json() });
  }
  async function sync(rpc) {
    let { seq } = rpc({ op: 'summary' });
    for (;;) {
      const response = await fetch(origin + '/v2/ledger?after=' + seq);
      assert.ok(response.ok);
      const page = Buffer.from(await response.arrayBuffer());
      const packets = [];
      for (let count = page.readUInt32LE(4), offset = 88; count > 0; count--) {
        const length = page.readUInt32LE(offset);
        packets.push(page.subarray(offset + 4, offset + 4 + length).toString('base64url'));
        offset += length + 4;
      }
      ({ seq } = rpc({ op: 'scan', packets }));
      if (seq === page.readUInt32LE(0)) return;
    }
  }
  for (const [i, amount] of [120, 85, 45].entries()) {
    const packet = join(directory, 'mint-' + i + '.packet');
    execFileSync(tool, ['mint', seed, addresses[i], String(amount), packet], { windowsHide: true });
    await submit(await readFile(packet), { kind: 'issuance', payee: i, amount });
  }
  for (const [payer, payee, amount] of [[0, 1, 13], [1, 2, 21], [0, 2, 34], [2, 0, 17], [1, 0, 12], [2, 1, 8]]) {
    await sync(wallet[payer]);
    const { pending } = wallet[payer]({ op: 'prepare', address: addresses[payee], amount });
    await submit(Buffer.from(pending.packet, 'base64url'), { kind: 'transfer', payer, payee, amount });
  }
  const summary = { origin, pid: server.pid, database, witness, networkPin, records: log.length };
  await writeFile(join(directory, 'synthetic.json'), JSON.stringify({ ...summary, log }, null, 2), { mode: 0o600 });
  server.unref();
  console.log(JSON.stringify(summary));
} catch (error) {
  server.kill();
  throw error;
}
