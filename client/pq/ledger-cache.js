import { memorySequenceLimit } from './ledger-stream.js';

export function pagedCache(cache) {
  const checkpoint = cache?.checkpoint;
  return typeof cache?.sealed === 'string' && cache.sealed.startsWith('swp1.') && cache.sealed.length <= 1024 &&
    Number.isInteger(checkpoint?.seq) && checkpoint.seq >= 0 && checkpoint.seq <= (1 << 28) &&
    typeof checkpoint.root === 'string' && /^[a-f0-9]{96}$/.test(checkpoint.root) &&
    typeof checkpoint.history === 'string' && /^[a-f0-9]{64}$/.test(checkpoint.history);
}

export async function openLedgerCache({ rpc, readCheckpoint, wallet, scope, signal }) {
  const storage = await rpc({ op: 'open_storage', scope });
  if (storage.reason === 'busy') throw new Error('This wallet is open in another tab. Lock it there and sync again.');
  let attached = false;
  try {
    // Another tab may have saved a newer root before it released the page files.
    // Read the checkpoint only after both files are exclusively held by this worker.
    signal.throwIfAborted();
    const stored = await readCheckpoint(wallet);
    signal.throwIfAborted();
    const cache = stored?.cache;
    if (storage.paged) {
      const resume = pagedCache(cache) && cache.checkpoint.seq <= stored.seq;
      const result = await rpc({ op: 'attach_storage', scope, checkpoint: resume ? cache.checkpoint : null, value: resume ? cache.sealed : null });
      attached = true;
      signal.throwIfAborted();
      return result;
    }
    if (!pagedCache(cache) && cache?.checkpoint?.seq > 0 && cache.checkpoint.seq <= Math.min(stored.seq, memorySequenceLimit) &&
        typeof cache.sealed === 'string' && cache.sealed.length <= 22_370_000) {
      await rpc({ op: 'restore_snapshot', checkpoint: cache.checkpoint, value: cache.sealed }).catch(() => {});
    }
    signal.throwIfAborted();
    return storage;
  } finally {
    if (storage.paged && !attached) {
      try { await rpc({ op: 'close_storage', scope }); }
      catch { /* Locking the wallet also terminates the worker and releases its files. */ }
    }
  }
}
