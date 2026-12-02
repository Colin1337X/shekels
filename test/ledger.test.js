import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createService } from '../main.js';
import { openLedger } from '../server/ledger.js';
import { createVault, unlockVault } from '../client/wallet.js';
import { hex, random } from '../shared/protocol.js';

const freshId = () => hex(random(32));

test('signed spends conserve SCP through replays, competing spends and service restart', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'swift-ledger-'));
  const database = join(dir, 'transactions.db');
  let service;
  let server;
  async function start(port = 0) {
    service = createService({ database });
    server = service.app.listen(port, '127.0.0.1');
    await once(server, 'listening');
    return server.address().port;
  }
  async function stop() {
    if (!server?.listening) return;
    const done = once(server, 'close');
    server.close();
    await done;
    service.close();
  }
  try {
    const port = await start();
    const origin = 'http://127.0.0.1:' + port;
    const password = 'synthetic password for tests';
    const { wallet: alice, vault } = await createVault(origin, password);
    const { wallet: bob } = await createVault(origin, password);
    assert.equal((await unlockVault(vault, password)).address, alice.address);
    await assert.rejects(unlockVault(vault, 'wrong password'), /could not be unlocked/);
    await Promise.all([alice.register(), bob.register()]);
    const treasury = openLedger(database);
    try {
      const reference = freshId();
      const issuance = treasury.issue(alice.address, 100, reference);
      assert.deepEqual(treasury.issue(alice.address, 100, reference), issuance);
    } finally {
      treasury.close();
    }

    const first = await alice.prepare(bob.address, 45);
    const second = await alice.prepare(bob.address, 45);
    const verified = await alice.send(first);
    const copies = await Promise.all([alice.send(first), alice.send(first)]);
    assert.deepEqual(copies, [verified, verified]);
    await assert.rejects(alice.send({ ...second, amount: 44 }), /Invalid wallet signature/);
    const third = await alice.prepare(bob.address, 45);
    const competing = [second, third];
    const races = await Promise.allSettled(competing.map((spend) => alice.send(spend)));
    assert.equal(races.filter(({ status }) => status === 'fulfilled').length, 1);
    assert.match(races.find(({ status }) => status === 'rejected').reason.message, /Insufficient SCP/);
    const [sender, recipient] = await Promise.all([alice.activity(), bob.activity()]);
    assert.equal(sender.balance, 10);
    assert.equal(recipient.balance, 90);
    assert.ok([...sender.entries, ...recipient.entries].every(({ verified }) => verified));
    assert.equal((await bob.activity(undefined, first.tx)).entries[0].amount, 45);

    const { entries } = await (await fetch(origin + '/v1/ledger')).json();
    assert.equal(entries.length, 3);
    assert.ok(entries.every((entry) => !('amount' in entry) && !('payer' in entry) && !('payee' in entry)));
    assert.ok(!JSON.stringify(entries).includes(alice.address));
    assert.ok(!JSON.stringify(entries).includes(bob.address));

    await stop();
    await start(port);
    const reopened = await unlockVault(vault, password);
    await reopened.register();
    assert.equal((await reopened.activity()).balance, 10);
    assert.deepEqual(await reopened.send(first), verified);
    assert.equal((await bob.activity()).balance, 90);
    const replenishment = openLedger(database);
    try { replenishment.issue(alice.address, 100, freshId()); } finally { replenishment.close(); }
    const rejected = competing[races.findIndex(({ status }) => status === 'rejected')];
    await assert.rejects(reopened.send(rejected), /Insufficient SCP/);
    assert.equal((await reopened.activity()).balance, 110);
  } finally {
    await stop();
    await rm(dir, { recursive: true, force: true });
  }
});
