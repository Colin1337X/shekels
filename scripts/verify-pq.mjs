import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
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

test('WASM wallets and the C server reject proof changes and competing spends', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'swift-pq-test-'));
  const db = join(dir, 'shielded.db');
  const witness = join(dir, 'witness.db');
  const secret = join(dir, 'treasury.seed');
  const key = join(dir, 'treasury.pub');
  const mintPath = join(dir, 'mint.packet');
  const localPort = await port();
  const origin = 'http://127.0.0.1:' + localPort;
  let running;
  async function start() {
    running = spawn(executable, ['serve-local', db, witness, key, String(localPort)], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    const started = await Promise.race([
      once(running.stdout, 'data').then(([message]) => String(message)),
      once(running, 'exit').then(([code]) => 'Exit ' + code),
    ]);
    assert.match(started, /SWIFT-PQ API listening/);
    const response = await fetch(origin + '/v2/network');
    assert.equal(response.status, 200);
    return response.json();
  }
  async function stop() {
    if (!running || running.exitCode !== null || running.signalCode !== null) return;
    const stopped = once(running, 'exit');
    running.kill();
    await stopped;
  }
  const submit = (packet) => fetch(origin + '/v2/transactions', {
    method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: packet,
  });
  async function scan(wallet, commit = true) {
    const { seq } = wallet({ op: 'summary' });
    const response = await fetch(origin + '/v2/ledger?after=' + seq);
    assert.equal(response.status, 200);
    const page = Buffer.from(await response.arrayBuffer());
    const packets = [];
    for (let count = page.readUInt32LE(4), p = 88; count > 0; count--) {
      const length = page.readUInt32LE(p);
      packets.push(page.subarray(p + 4, p + 4 + length).toString('base64url'));
      p += 4 + length;
    }
    wallet({ op: 'begin_scan' });
    const summary = wallet({ op: 'scan', packets });
    assert.equal(wallet({ op: 'root', seq: summary.seq }), page.subarray(8, 56).toString('hex'));
    const current = await (await fetch(origin + '/v2/checkpoint')).json();
    assert.equal(current.seq, summary.seq);
    assert.equal(current.root, page.subarray(8, 56).toString('hex'));
    assert.equal(current.history, page.subarray(56, 88).toString('hex'));
    assert.deepEqual(wallet({ op: 'checkpoint', seq: summary.seq }), current);
    wallet({ op: 'finish_scan', commit });
    return summary;
  }

  try {
    execFileSync(tool, ['treasury', secret, key], { windowsHide: true });
    execFileSync(executable, ['init-local', db, witness, key], { windowsHide: true });
    const meta = await start();
    assert.equal(meta.currency, 'SHKL');
    assert.equal(meta.protocol, 2);
    const alice = await engine();
    const bob = await engine();
    const pin = 'sw2pin:' + meta.network + ':' + createHash('sha256').update(Buffer.from(meta.treasury, 'hex')).digest('hex');
    const make = { op: 'create', origin, network: meta.network, treasury: meta.treasury, password, pin };
    assert.throws(() => alice({ ...make, pin: 'sw2pin:' + meta.network + ':' + '00'.repeat(32) }), /trusted network and treasury key/);
    const sender = alice(make);
    const recipient = bob(make);
    assert.throws(() => bob({ op: 'open', vault: recipient.vault, password: 'incorrect' }), /Check the wallet password/);
    assert.equal(bob({ op: 'open', vault: recipient.vault, password }).address, recipient.address);
    execFileSync(tool, ['mint', secret, sender.address, '50', mintPath], { windowsHide: true });
    const mint = await readFile(mintPath);
    assert.equal((await submit(mint)).status, 201);
    assert.equal((await submit(mint)).status, 200);
    assert.equal((await scan(alice, false)).balance, 50);
    assert.equal(alice({ op: 'summary' }).balance, 0);
    assert.equal(alice({ op: 'checkpoint', seq: 1 }), null);
    assert.equal((await scan(alice)).balance, 50);
    assert.equal((await scan(bob)).balance, 0);

    const prepared = alice({ op: 'prepare', address: recipient.address, amount: 13 });
    assert.deepEqual(alice({ op: 'restore', value: prepared.sealed }), prepared.pending);
    assert.deepEqual(alice({ op: 'pending_outcome', pending: prepared.pending }), { state: 'pending' });
    const candidates = [
      prepared.pending,
      alice({ op: 'prepare', address: recipient.address, amount: 7 }).pending,
    ];
    const packets = candidates.map(({ packet }) => Buffer.from(packet, 'base64url'));
    const mutated = Buffer.from(packets[0]);
    mutated[250] ^= 1;
    assert.equal((await submit(mutated)).status, 400);
    const replies = await Promise.all(packets.map(submit));
    assert.deepEqual(replies.map(({ status }) => status).sort(), [201, 409]);
    const accepted = replies.findIndex(({ status }) => status === 201);
    const paid = candidates[accepted];
    assert.equal((await scan(alice)).balance, 50 - paid.amount);
    assert.equal((await scan(bob)).balance, paid.amount);
    const receipt = bob({ op: 'receipt', tx: paid.tx, tag: paid.receipt, amount: paid.amount });
    assert.equal(receipt.kind, 'received');
    assert.throws(() => bob({ op: 'receipt', tx: paid.tx, tag: '00'.repeat(32), amount: paid.amount }), /does not match/);
    assert.deepEqual(alice({ op: 'export_receipt', tx: paid.tx }), { tx: paid.tx, tag: paid.receipt, amount: paid.amount });
    assert.deepEqual(alice({ op: 'pending_outcome', pending: paid }), { state: 'confirmed', seq: receipt.seq });
    assert.deepEqual(alice({ op: 'pending_outcome', pending: candidates[1 - accepted] }), { state: 'conflicted' });

    const checkpoint = alice({ op: 'checkpoint', seq: receipt.seq });
    const value = alice({ op: 'snapshot', checkpoint });
    alice({ op: 'open', vault: sender.vault, password });
    assert.throws(() => alice({ op: 'restore_snapshot', checkpoint: { ...checkpoint, history: '00'.repeat(32) }, value }), /authentication failed/);
    alice({ op: 'restore_snapshot', checkpoint, value });
    assert.equal(alice({ op: 'summary' }).balance, 50 - paid.amount);
    assert.deepEqual(alice({ op: 'export_receipt', tx: paid.tx }), { tx: paid.tx, tag: paid.receipt, amount: paid.amount });

    const ledger = new DatabaseSync(db, { readOnly: true });
    try {
      assert.deepEqual(ledger.prepare('PRAGMA table_info(records)').all().map(({ name }) => name), ['seq', 'id', 'packet']);
      assert.equal(ledger.prepare('SELECT count(*) AS n FROM nullifiers').get().n, 2);
      for (const { packet } of ledger.prepare('SELECT packet FROM records').all()) {
        assert.ok(!Buffer.from(packet).includes(Buffer.from(sender.address)));
        assert.ok(!Buffer.from(packet).includes(Buffer.from(recipient.address)));
      }
    } finally { ledger.close(); }

    await stop();
    await setTimeout(200);
    assert.deepEqual(await start(), meta);
    assert.equal((await submit(packets[accepted])).status, 200);
    assert.equal((await scan(bob)).balance, paid.amount);
    const topUpPath = join(dir, 'topup.packet');
    execFileSync(tool, ['mint', secret, sender.address, '10', topUpPath], { windowsHide: true });
    assert.equal((await submit(await readFile(topUpPath))).status, 201);
    const updated = await scan(alice);
    const combine = alice({ op: 'combine' }).pending;
    assert.deepEqual(alice({ op: 'pending_outcome', pending: combine }), { state: 'pending' });
    assert.equal((await submit(Buffer.from(combine.packet, 'base64url'))).status, 201);
    const final = await scan(alice);
    assert.equal(final.balance, updated.balance);
    assert.deepEqual(alice({ op: 'pending_outcome', pending: combine }), { state: 'confirmed', seq: final.seq });
  } finally {
    await stop();
    await rm(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});
