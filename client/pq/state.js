const name = 'swift.wallet.v2.state';
let database;

function connect() {
  if (database) return database;
  database = new Promise((resolve, reject) => {
    const opening = indexedDB.open(name, 1);
    opening.addEventListener('upgradeneeded', () => {
      const db = opening.result;
      const outbox = db.createObjectStore('outbox', { keyPath: ['wallet', 'tx'] });
      outbox.createIndex('wallet', 'wallet');
      db.createObjectStore('checkpoint');
    });
    opening.addEventListener('success', () => {
      const db = opening.result;
      db.addEventListener('versionchange', () => {
        db.close();
        database = undefined;
      });
      resolve(db);
    });
    opening.addEventListener('error', () => reject(opening.error));
    opening.addEventListener('blocked', () => reject(new Error('Close other wallet windows to update storage.')));
  }).catch((error) => {
    database = undefined;
    throw error;
  });
  return database;
}

async function withStore(name, mode, operation) {
  const db = await connect();
  return new Promise((resolve, reject) => {
    const transaction = mode === 'readwrite' ? db.transaction(name, mode, { durability: 'strict' }) : db.transaction(name);
    let value;
    transaction.addEventListener('complete', () => resolve(value));
    transaction.addEventListener('abort', () => reject(transaction.error || new Error('Wallet storage transaction stopped.')));
    operation(transaction.objectStore(name), (result) => { value = result; });
  });
}

function onSuccess(request, callback) {
  request.addEventListener('success', () => callback(request.result));
}

export function readOutbox(wallet) {
  return withStore('outbox', 'readonly', (store, done) => onSuccess(store.index('wallet').getAll(wallet), done));
}

export function reserveOutbox(record) {
  return withStore('outbox', 'readwrite', (store, done) => {
    onSuccess(store.index('wallet').count(record.wallet), (count) => {
      if (count === 0) store.add(record);
      done(count === 0);
    });
  });
}

export function importOutbox(record) {
  return withStore('outbox', 'readwrite', (store) => {
    onSuccess(store.get([record.wallet, record.tx]), (existing) => {
      if (!existing) store.add(record);
    });
  });
}

export function removeOutbox(wallet, tx) {
  return withStore('outbox', 'readwrite', (store) => { store.delete([wallet, tx]); });
}

export function readCheckpoint(wallet) {
  return withStore('checkpoint', 'readonly', (store, done) => onSuccess(store.get(wallet), done));
}

export function sameCheckpoint(left, right) {
  if (!left || !right) return left === right;
  return left.seq === right.seq && left.root === right.root && left.history === right.history;
}

export function advanceCheckpoint(wallet, expected, candidate) {
  return withStore('checkpoint', 'readwrite', (store, done) => {
    onSuccess(store.get(wallet), (current) => {
      const advance = sameCheckpoint(current, expected) && current?.cache?.sealed === expected?.cache?.sealed &&
        (!current || candidate.seq > current.seq || sameCheckpoint(candidate, current));
      if (advance) store.put(candidate, wallet);
      done(advance);
    });
  });
}
