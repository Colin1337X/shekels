import assert from 'node:assert/strict';
import test from 'node:test';
import { openLedgerCache } from '../client/pq/ledger-cache.js';
import { memorySequenceLimit, scanLedgerPage } from '../client/pq/ledger-stream.js';
import { PageStorage } from '../client/pq/page-storage.js';

test('a wallet opening page files attaches the checkpoint committed before their release', async () => {
  const grant = Promise.withResolvers();
  const scope = 'a'.repeat(64);
  const old = { seq: 1, root: 'a'.repeat(96), history: 'b'.repeat(64) };
  const latest = { ...old, seq: 2, history: 'c'.repeat(64) };
  let stored = { ...old, cache: { checkpoint: old, sealed: 'swp1.first' } };
  const steps = [];
  const rpc = async (request) => {
    steps.push(request.op);
    assert.equal(request.scope, scope);
    if (request.op === 'open_storage') return grant.promise;
    assert.deepEqual(request, { op: 'attach_storage', scope, checkpoint: latest, value: 'swp1.second' });
    return { paged: true, restored: true };
  };
  const readCheckpoint = async () => { steps.push('read_checkpoint'); return stored; };
  const opening = openLedgerCache({ rpc, readCheckpoint, wallet: 'wallet', scope, signal: new AbortController().signal });
  assert.deepEqual(steps, ['open_storage']);
  stored = { ...latest, cache: { checkpoint: latest, sealed: 'swp1.second' } };
  grant.resolve({ paged: true });
  assert.deepEqual(await opening, { paged: true, restored: true });
  assert.deepEqual(steps, ['open_storage', 'read_checkpoint', 'attach_storage']);
});

test('busy page storage cannot fall back and an interrupted read releases the unused claim', async () => {
  const scope = 'a'.repeat(64);
  const controller = new AbortController();
  const steps = [];
  let busy = true;
  const rpc = async ({ op }) => {
    steps.push(op);
    if (op === 'open_storage') return busy ? { paged: false, reason: 'busy' } : { paged: true };
    assert.equal(op, 'close_storage');
  };
  const readCheckpoint = async () => {
    steps.push('read_checkpoint');
    controller.abort();
    return undefined;
  };
  const options = { rpc, readCheckpoint, wallet: 'wallet', scope, signal: controller.signal };
  await assert.rejects(openLedgerCache(options), /open in another tab/);
  assert.deepEqual(steps, ['open_storage']);
  busy = false;
  await assert.rejects(openLedgerCache(options), { name: 'AbortError' });
  assert.deepEqual(steps.slice(1), ['open_storage', 'read_checkpoint', 'close_storage']);
});

function page(tip, packets, extra = []) {
  const pieces = [Buffer.alloc(88)];
  pieces[0].writeUInt32LE(tip, 0);
  pieces[0].writeUInt32LE(packets.length, 4);
  pieces[0].fill(1, 8, 56).fill(2, 56);
  for (const bytes of packets) {
    const length = Buffer.alloc(4);
    length.writeUInt32LE(bytes.length);
    pieces.push(length, Uint8Array.from(bytes));
  }
  return Buffer.concat([...pieces, Uint8Array.from(extra)]);
}

function body(bytes, chunkSize) {
  let offset = 0;
  let cancelled = false;
  const response = new Response(new ReadableStream({
    pull(controller) {
      if (offset === bytes.length) controller.close();
      else {
        const chunk = bytes.subarray(offset, offset + chunkSize);
        controller.enqueue(chunk);
        offset += chunk.length;
      }
    },
    cancel() { cancelled = true; },
  }));
  return { response, cancelled: () => cancelled };
}

test('ledger stream accepts fragmented frames and holds a stable initial tip', async () => {
  const seen = [];
  const scan = async (packet, seq) => { seen.push([seq, [...packet]]); };
  const checkpoint = await scanLedgerPage(body(page(5, [[1], [2, 3], [4], [5]]), 3).response, 0, null, scan);
  assert.deepEqual(checkpoint, { seq: 5, root: '01'.repeat(48), history: '02'.repeat(32) });
  assert.deepEqual(await scanLedgerPage(body(page(6, [[6], [7]]), 1).response, 4, checkpoint, scan), checkpoint);
  assert.deepEqual(seen, [[1, [1]], [2, [2, 3]], [3, [4]], [4, [5]], [5, [6]]]);
  const other = { ...checkpoint, history: 'ab'.repeat(32) };
  await assert.rejects(scanLedgerPage(body(page(5, [[6]]), 8).response, 4, other, scan), /tip changed/);
  assert.equal(seen.length, 5);
});

test('Ledger download applies backpressure and detects incomplete, oversized and extra data', async () => {
  const complete = page(2, [[1], [2]]);
  let reads = 0;
  const pieces = [complete.subarray(0, 88), complete.subarray(88, 92), complete.subarray(92, 93), complete.subarray(93)];
  const response = { body: { getReader: () => ({
    read: async () => reads < pieces.length ? { value: pieces[reads++] } : { done: true },
    cancel: async () => {},
    releaseLock: () => {},
  }) } };
  await scanLedgerPage(response, 0, null, async (_, seq) => { assert.equal(reads, seq === 1 ? 3 : 4); });

  const scan = async () => {};
  const short = body(complete.subarray(0, -1), 16);
  await assert.rejects(scanLedgerPage(short.response, 0, null, scan), /Incomplete/);
  await assert.rejects(scanLedgerPage(body(page(1, [[1]], [0]), 90).response, 0, null, scan), /Unexpected/);
  const large = body(page(memorySequenceLimit + 1, [[1], [2], [3], [4]]), 1);
  await assert.rejects(scanLedgerPage(large.response, 0, null, () => assert.fail('scanned on unsupported storage'), false), /page storage/);
  assert.equal(large.cancelled(), true);
  const badLength = page(1, [[1]]);
  badLength.writeUInt32LE(0xffffffff, 88);
  await assert.rejects(scanLedgerPage(body(badLength, 4).response, 0, null, scan), /packet size/);
});

function testDirectory(files, busy) {
  const path = [];
  const directory = {
    async getDirectoryHandle(name) { path.push(name); return directory; },
    async getFileHandle(name) {
      return {
        async createSyncAccessHandle() {
          if (name === busy) throw new DOMException('file in use', 'NoModificationAllowedError');
          const file = {
            bytes: new Uint8Array(32), size: 0, closed: false, flushed: false,
            read(target, { at }) {
              const source = this.bytes.subarray(at, Math.min(at + target.length, this.size));
              target.set(source);
              return source.length;
            },
            write(input, { at }) { this.bytes.set(input, at); this.size = Math.max(this.size, at + input.length); return input.length; },
            getSize() { return this.size; },
            truncate(size) { this.size = size; },
            flush() { this.flushed = true; },
            close() { this.closed = true; },
          };
          files.push(file);
          return file;
        },
      };
    },
  };
  return { storage: { getDirectory: async () => directory }, path };
}

test('worker page bridge scopes files, transfers exact WASM bytes and releases partial opens', async () => {
  const memory = new WebAssembly.Memory({ initial: 1 });
  const pages = new PageStorage(() => memory);
  assert.equal(await pages.open(undefined, 'a'.repeat(64)), 'unavailable');
  await assert.rejects(pages.open(undefined, '../outside'), /scope/);
  const busy = [];
  assert.equal(await pages.open(testDirectory(busy, 'journal').storage, 'a'.repeat(64)), 'busy');
  assert.equal(busy[0].closed, true);
  assert.equal(pages.imports.storage_size(0), -1n);

  const files = [];
  const { storage, path } = testDirectory(files);
  assert.equal(await pages.open(storage, 'b'.repeat(64)), 'open');
  assert.deepEqual(path, ['swift.wallet.v2.pages', 'b'.repeat(64)]);
  const bytes = new Uint8Array(memory.buffer);
  bytes.set([3, 1, 4], 20);
  assert.equal(pages.imports.storage_write(0, 2n, 20, 3), 3);
  assert.equal(pages.imports.storage_read(0, 2n, 50, 8), 3);
  assert.deepEqual([...bytes.subarray(50, 53)], [3, 1, 4]);
  assert.equal(pages.imports.storage_size(0), 5n);
  assert.equal(pages.imports.storage_size(1), 0n);
  assert.equal(pages.imports.storage_write(1, 1n << 57n, 20, 3), -1);
  assert.equal(pages.imports.storage_read(1, -1n, 20, 3), -1);
  assert.equal(pages.imports.storage_flush(0), 1);
  assert.equal(files[0].flushed, true);
  assert.equal(pages.imports.storage_truncate(0, 0n), 1);
  assert.equal(pages.imports.storage_size(0), 0n);
  pages.close();
  assert.equal(files.every((file) => file.closed), true);
});
