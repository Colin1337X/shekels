import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { constants } from 'node:fs';
import { copyFile, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { walletEngine } from './pq-wallet-engine.mjs';

const suffix = process.platform === 'win32' ? '.exe' : '';
const root = (name) => fileURLToPath(new URL('../' + name, import.meta.url));
const executable = process.env.SWIFT_PQ_SERVER || root('pq-server/build/hardened/swift-pq-server' + suffix);
const tool = process.env.SWIFT_PQ_TOOL || root('pq-server/build/hardened/rust/release/swift-pq-tool' + suffix);
const wrapper = root('scripts/migrate-pq.mjs');
const wasm = await WebAssembly.compile(await readFile(root('pq/target/wasm32-unknown-unknown/release/swift_pq.wasm')));
const processOptions = { windowsHide: true, encoding: 'utf8', timeout: 180_000, env: { ...process.env, SWIFT_PQ_SERVER: executable } };

const digest = (value) => createHash('sha256').update(value).digest('hex');
const scan = (wallet, packets) => wallet({ op: 'scan', packets: packets.map((packet) => Buffer.from(packet).toString('base64url')) });
const cli = (args) => execFileSync(process.execPath, [wrapper, ...args], processOptions);
const treasury = (args) => execFileSync(tool, args, processOptions);
const dbs = (dir, name) => [join(dir, name + '.db'), join(dir, name + '.witness.db')];

async function start(args, env, children) {
  const port = await new Promise((resolve, reject) => {
    const socket = createServer();
    socket.once('error', reject);
    socket.listen(0, '127.0.0.1', () => {
      const selected = socket.address().port;
      socket.close((error) => error ? reject(error) : resolve(String(selected)));
    });
  });
  const child = spawn(executable, [...args, port], { env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  const exited = new Promise((resolve) => child.once('close', resolve));
  children.push({ child, exited });
  await new Promise((resolve, reject) => {
    let output = '';
    const timer = setTimeout(() => reject(new Error('Disposable migration service did not start.')), 10_000);
    child.stderr.on('data', (chunk) => { output += chunk; });
    child.stdout.on('data', (chunk) => {
      output += chunk;
      if (output.includes('listening on 127.0.0.1:' + port)) { clearTimeout(timer); resolve(); }
    });
    child.once('error', (error) => { clearTimeout(timer); reject(error); });
    child.once('close', (code) => { clearTimeout(timer); reject(new Error(`Disposable migration service exited (${code}): ${output}`)); });
  });
  return port;
}

function txid(network, packet) {
  const output = 48 + 1568 + 12 + 84 + 16;
  const body = packet[0] === 1 ? 33 + output : 33 + 3 * 48 + 2 * output;
  return createHash('sha3-256').update('SWIFT-PQ/SHKL/txid/v2').update(network).update(packet.subarray(0, body)).digest();
}

function createLegacy(file, network, key, checkpoint, packets) {
  const db = new DatabaseSync(file);
  try {
    db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE metadata(singleton INTEGER PRIMARY KEY CHECK(singleton=1), network BLOB NOT NULL, treasury BLOB NOT NULL, tip INTEGER NOT NULL, leaves INTEGER NOT NULL, root BLOB NOT NULL); CREATE TABLE records(seq INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, packet BLOB NOT NULL)');
    const counts = packets.reduce((total, packet) => total + (packet[0] === 1 ? 1 : 2), 0);
    db.prepare('INSERT INTO metadata VALUES (1,?,?,?,?,?)').run(network, key, checkpoint.seq, counts, Buffer.from(checkpoint.root, 'hex'));
    const insert = db.prepare('INSERT INTO records VALUES (?,?,?)');
    for (const [i, packet] of packets.entries()) insert.run(i + 1, txid(network, packet), packet);
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  } finally { db.close(); }
}

test('offline-approved legacy migration preserves packet history, wallet notes and treasury and recovers partial publication', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'swift-migrate-test-'));
  const children = [];
  try {
    const seed = join(dir, 'treasury.seed');
    const keyPath = join(dir, 'treasury.pub');
    treasury(['treasury', seed, keyPath]);
    const key = await readFile(keyPath);
    const network = randomBytes(32);
    const mintPath = join(dir, 'mint.packet');
    const alice = await walletEngine(wasm);
    const bob = await walletEngine(wasm);
    const password = 'disposable migration wallet password';
    const make = { op: 'create', origin: 'http://127.0.0.1:1', network: network.toString('hex'), treasury: key.toString('hex'), password,
      pin: 'sw2pin:' + network.toString('hex') + ':' + digest(key) };
    const left = alice(make);
    const right = bob(make);
    treasury(['mint', seed, left.address, '50', mintPath]);
    const mint = await readFile(mintPath);
    assert.equal(scan(alice, [mint]).balance, 50);
    const initial = alice({ op: 'checkpoint', seq: 1 });
    const outgoing = alice({ op: 'prepare', address: right.address, amount: 13 }).pending;
    const spend = Buffer.from(outgoing.packet, 'base64url');
    assert.equal(scan(alice, [spend]).balance, 37);
    assert.equal(scan(bob, [mint, spend]).balance, 13);
    const checkpoint = alice({ op: 'checkpoint', seq: 2 });

    const source = join(dir, 'legacy # source.db');
    const trusted = join(dir, 'trusted standalone ledger snapshot.db');
    createLegacy(source, network, key, checkpoint, [mint, spend]);
    const sourceHash = digest(await readFile(source));
    await copyFile(source, trusted, constants.COPYFILE_EXCL);
    const independentManifest = join(dir, 'trusted.manifest');
    const candidateManifest = join(dir, 'candidate.manifest');
    cli(['inspect', trusted, keyPath, independentManifest]);
    const trustedSha256 = digest(await readFile(independentManifest));
    const inspected = JSON.parse(cli(['inspect', source, keyPath, candidateManifest]));
    assert.equal(inspected.candidateSha256, trustedSha256);
    assert.equal(inspected.root, checkpoint.root);
    assert.equal(inspected.history, checkpoint.history);
    assert.equal(inspected.leaves, 3);
    const approval = join(dir, 'reviewed.approval');
    const rejected = spawnSync(tool, ['approve-migration', seed, candidateManifest, '0'.repeat(64), approval], processOptions);
    assert.equal(rejected.status, 1);
    await assert.rejects(stat(approval), { code: 'ENOENT' });
    treasury(['approve-migration', seed, candidateManifest, trustedSha256, approval]);

    const earlier = join(dir, 'earlier checkpoint.db');
    const unapproved = dbs(dir, 'unapproved');
    createLegacy(earlier, network, key, initial, [mint]);
    const wrongHistory = spawnSync(process.execPath, [wrapper, 'import', earlier, ...unapproved, keyPath, approval], processOptions);
    assert.equal(wrongHistory.status, 1);
    for (const path of unapproved) await assert.rejects(stat(path), { code: 'ENOENT' });

    const pairing = dbs(dir, 'restored');
    const args = ['import', source, ...pairing, keyPath, approval];
    assert.equal(JSON.parse(cli(args)).candidateSha256, trustedSha256);
    assert.match(cli(args), /Existing ledger and witness match/);

    const interrupted = dbs(dir, 'interrupted publication');
    await copyFile(pairing[0], interrupted[0], constants.COPYFILE_EXCL);
    const interruptedHash = digest(await readFile(interrupted[0]));
    await assert.rejects(stat(interrupted[1]), { code: 'ENOENT' });
    cli(['import', source, ...interrupted, keyPath, approval]);
    assert.equal(digest(await readFile(interrupted[0])), interruptedHash);

    for (const [ledgerPath, witnessPath] of [pairing, interrupted]) {
      const ledger = new DatabaseSync(ledgerPath, { readOnly: true });
      const witness = new DatabaseSync(witnessPath, { readOnly: true });
      try {
        const state = ledger.prepare('SELECT network,treasury,tip,leaves,root,history FROM metadata').get();
        assert.deepEqual(witness.prepare('SELECT network,treasury,tip,leaves,root,history FROM checkpoint').get(), state);
        assert.deepEqual(Buffer.from(state.network), network);
        assert.deepEqual(Buffer.from(state.treasury), key);
        assert.equal(state.tip, checkpoint.seq);
        assert.equal(state.leaves, 3);
        assert.equal(Buffer.from(state.root).toString('hex'), checkpoint.root);
        assert.equal(Buffer.from(state.history).toString('hex'), checkpoint.history);
        const records = ledger.prepare('SELECT seq,id,packet FROM records ORDER BY seq').all();
        assert.deepEqual(records.map((record) => Buffer.from(record.packet)), [mint, spend]);
        assert.deepEqual(records.map((record) => Buffer.from(record.id)), [txid(network, mint), txid(network, spend)]);
        assert.equal(bob({ op: 'open', vault: right.vault, password }).address, right.address);
        assert.equal(scan(bob, records.map((record) => record.packet)).balance, 13);
        assert.equal(bob({ op: 'receipt', tx: outgoing.tx, tag: outgoing.receipt, amount: 13 }).kind, 'received');
      } finally { witness.close(); ledger.close(); }
    }
    assert.equal(digest(await readFile(source)), sourceHash);
    for (const sidecar of ['-wal', '-shm', '-journal']) await assert.rejects(stat(source + sidecar), { code: 'ENOENT' });

    const authority = join(dir, 'independent.db');
    const authoritySeed = join(dir, 'independent.seed');
    const authorityKey = join(dir, 'independent.pub');
    const writer = join(dir, 'independent.writer');
    treasury(['treasury', authoritySeed, authorityKey]);
    await writeFile(writer, randomBytes(32), { flag: 'wx', mode: 0o600 });
    execFileSync(executable, ['witness-init', authority, inspected.network, String(inspected.seq), String(inspected.leaves), inspected.root, inspected.history], processOptions);
    const witnessPort = await start(['witness-serve', authority, authoritySeed, writer], process.env, children);
    const env = { ...processOptions.env, SWIFT_WITNESS_HOST: '127.0.0.1', SWIFT_WITNESS_PORT: witnessPort,
      SWIFT_WITNESS_PUBLIC_KEY: authorityKey, SWIFT_WITNESS_WRITER_TOKEN: writer };
    assert.match(execFileSync(executable, ['activate', ...pairing, keyPath], { ...processOptions, env }), /Activated independent/);
    const port = await start(['serve', ...pairing, keyPath], env, children);
    const api = 'http://127.0.0.1:' + port;
    const snapshot = await fetch(api + '/v2/checkpoint', { signal: AbortSignal.timeout(5000) });
    assert.equal(snapshot.status, 200);
    assert.deepEqual(await snapshot.json(), { seq: checkpoint.seq, root: checkpoint.root, history: checkpoint.history });
    const identity = await fetch(api + '/v2/network', { signal: AbortSignal.timeout(5000) });
    assert.equal(identity.status, 200);
    assert.deepEqual(await identity.json(), { protocol: 2, currency: 'SHKL', network: network.toString('hex'), treasury: key.toString('hex') });
  } finally {
    for (const { child } of children.toReversed()) child.kill();
    await Promise.all(children.map(({ exited }) => exited));
    await rm(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});
