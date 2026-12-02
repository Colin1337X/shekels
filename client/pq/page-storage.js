const maxOffset = BigInt(Number.MAX_SAFE_INTEGER);

function position(offset) {
  if (offset < 0n || offset > maxOffset) throw new RangeError('Invalid wallet storage offset.');
  return Number(offset);
}

export class PageStorage {
  #files = [];

  constructor(memory) {
    const withFile = (file, operation, fallback = -1) => {
      try { return operation(this.#files[file]); }
      catch { return fallback; }
    };
    const bytes = (ptr, len) => new Uint8Array(memory().buffer, ptr >>> 0, len >>> 0);
    this.imports = {
      storage_read: (file, offset, ptr, len) => withFile(file, (handle) => handle.read(bytes(ptr, len), { at: position(offset) })),
      storage_write: (file, offset, ptr, len) => withFile(file, (handle) => handle.write(bytes(ptr, len), { at: position(offset) })),
      storage_size: (file) => withFile(file, (handle) => BigInt(handle.getSize()), -1n),
      storage_truncate: (file, size) => withFile(file, (handle) => { handle.truncate(position(size)); return 1; }, 0),
      storage_flush: (file) => withFile(file, (handle) => { handle.flush(); return 1; }, 0),
    };
  }

  async open(storage, scope) {
    if (!/^[a-f0-9]{64}$/.test(scope)) throw new Error('Invalid wallet storage scope.');
    if (this.#files.length) throw new Error('Wallet storage is already open.');
    if (!storage?.getDirectory) return 'unavailable';
    try {
      const root = await storage.getDirectory();
      const parent = await root.getDirectoryHandle('swift.wallet.v2.pages', { create: true });
      const directory = await parent.getDirectoryHandle(scope, { create: true });
      for (const name of ['index', 'journal']) {
        const file = await directory.getFileHandle(name, { create: true });
        if (!file.createSyncAccessHandle) { this.close(); return 'unavailable'; }
        this.#files.push(await file.createSyncAccessHandle());
      }
      return 'open';
    } catch (error) {
      this.close();
      if (error.name === 'NoModificationAllowedError') return 'busy';
      if (['SecurityError', 'NotAllowedError', 'NotSupportedError'].includes(error.name)) return 'unavailable';
      throw new Error('Could not open local wallet storage.');
    }
  }

  close() {
    for (const file of this.#files) {
      try { file.close(); } catch { /* The worker releases handles on termination. */ }
    }
    this.#files = [];
  }
}
