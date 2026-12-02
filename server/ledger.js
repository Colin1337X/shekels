import { DatabaseSync } from 'node:sqlite';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { amountOk, fixedHex, hex, id, random, signedBytes, unhex, walletId } from '../shared/protocol.js';
import { envelopeOk, sealReceipt } from '../shared/receipts.js';

export class LedgerError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
function check(condition, message = 'Invalid request.', status = 400) {
  if (!condition) throw new LedgerError(status, message);
}

export function openLedger(path) {
  const db = new DatabaseSync(path);
  try {
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS swift_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS swift_wallets (
        id TEXT PRIMARY KEY, signingKey TEXT NOT NULL, receivingKey TEXT NOT NULL,
        balance INTEGER NOT NULL DEFAULT 0 CHECK(balance BETWEEN 0 AND 9007199254740991)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS swift_entries (
        seq INTEGER PRIMARY KEY, tx TEXT NOT NULL UNIQUE, payer TEXT REFERENCES swift_wallets(id),
        payee TEXT NOT NULL REFERENCES swift_wallets(id), amount INTEGER NOT NULL CHECK(amount > 0),
        payerInfo TEXT, payeeInfo TEXT NOT NULL, created INTEGER NOT NULL,
        CHECK ((payer IS NULL) = (payerInfo IS NULL))
      ) STRICT;
      CREATE TABLE IF NOT EXISTS swift_rejections (
        tx TEXT PRIMARY KEY, payer TEXT NOT NULL REFERENCES swift_wallets(id), reason TEXT NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS swift_entries_payer ON swift_entries(payer, seq);
      CREATE INDEX IF NOT EXISTS swift_entries_payee ON swift_entries(payee, seq);
    `);
    db.prepare("INSERT OR IGNORE INTO swift_metadata VALUES ('network', ?)").run(hex(random(32)));
  } catch (error) {
    db.close();
    throw error;
  }
  const network = db.prepare("SELECT value FROM swift_metadata WHERE key = 'network'").get().value;
  const publicEntry = 'seq, tx, payerInfo, payeeInfo, created';
  const privateEntry = 'seq, tx, payer, payee, amount, payerInfo, payeeInfo, created';
  const getWallet = db.prepare('SELECT * FROM swift_wallets WHERE id = ?');
  const getEntry = db.prepare('SELECT ' + privateEntry + ' FROM swift_entries WHERE tx = ?');
  const register = db.prepare('INSERT OR IGNORE INTO swift_wallets (id, signingKey, receivingKey) VALUES (?, ?, ?)');
  const getRejection = db.prepare('SELECT payer, reason FROM swift_rejections WHERE tx = ?');
  const rejectSpend = db.prepare('INSERT INTO swift_rejections (tx, payer, reason) VALUES (?, ?, ?)');
  const debit = db.prepare('UPDATE swift_wallets SET balance = balance - ? WHERE id = ? AND balance >= ?');
  const credit = db.prepare('UPDATE swift_wallets SET balance = balance + ? WHERE id = ? AND balance <= 9007199254740991 - ?');
  const insert = db.prepare('INSERT INTO swift_entries (tx, payer, payee, amount, payerInfo, payeeInfo, created) VALUES (?, ?, ?, ?, ?, ?, ?)');
  const ledgerPage = db.prepare('SELECT ' + publicEntry + ' FROM swift_entries WHERE seq > ? ORDER BY seq LIMIT 51');
  const activityPage = db.prepare('SELECT ' + privateEntry +
    ' FROM swift_entries WHERE (payer = ? OR payee = ?) AND seq < ? ORDER BY seq DESC LIMIT 51');

  function atomic(operation, write = true) {
    db.exec(write ? 'BEGIN IMMEDIATE' : 'BEGIN');
    try {
      const result = operation();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  function wallet(address) {
    check(id(address));
    const found = getWallet.get(address);
    check(found, 'Wallet address is not registered.', 404);
    return found;
  }

  function verify(operation, key, signature, values) {
    check(fixedHex(signature, ml_dsa87.lengths.signature));
    let valid = false;
    try {
      valid = ml_dsa87.verify(unhex(signature), signedBytes(operation, network, values), unhex(key));
    } catch {
      // The verifier can reject malformed keys or signatures.
    }
    check(valid, 'Invalid wallet signature.', 403);
  }

  function entryResult(entry) {
    return { tx: entry.tx, seq: entry.seq, created: entry.created };
  }

  function page(rows) {
    return { entries: rows.slice(0, 50), more: rows.length > 50 };
  }

  return {
    network,
    close: () => db.close(),
    register({ signingKey, receivingKey, signature }) {
      check(fixedHex(signingKey, ml_dsa87.lengths.publicKey) && fixedHex(receivingKey, ml_kem1024.lengths.publicKey));
      const address = walletId(signingKey, receivingKey);
      verify('register', signingKey, signature, [address, signingKey, receivingKey]);
      // Encapsulation validates the public-key encoding before the address can receive credit.
      try {
        ml_kem1024.encapsulate(unhex(receivingKey)).sharedSecret.fill(0);
      } catch {
        throw new LedgerError(400, 'Invalid receipt key.');
      }
      register.run(address, signingKey, receivingKey);
      return { address, network };
    },
    keys(address) {
      const { signingKey, receivingKey } = wallet(address);
      return { address, signingKey, receivingKey };
    },
    transfer({ tx, payer, payee, amount, payerInfo, payeeInfo, signature }) {
      check(id(tx) && id(payer) && id(payee) && payer !== payee && amountOk(amount));
      check(envelopeOk(payerInfo) && envelopeOk(payeeInfo));
      verify('transfer', wallet(payer).signingKey, signature, [tx, payer, payee, amount, payerInfo, payeeInfo]);
      const result = atomic(() => {
        const previous = getEntry.get(tx);
        if (previous) {
          check(previous.payer === payer && previous.payee === payee && previous.amount === amount &&
            previous.payerInfo === payerInfo && previous.payeeInfo === payeeInfo, 'Transfer ID already used.', 409);
          return entryResult(previous);
        }
        const rejection = getRejection.get(tx);
        if (rejection) {
          check(rejection.payer === payer, 'Transfer ID already used.', 409);
          return { reason: rejection.reason };
        }
        const sender = wallet(payer);
        const recipient = getWallet.get(payee);
        const reason = !recipient ? 'Wallet address is not registered.' :
          sender.balance < amount ? 'Insufficient SCP.' :
          recipient.balance > Number.MAX_SAFE_INTEGER - amount ? 'Recipient balance limit reached.' : '';
        if (reason) {
          rejectSpend.run(tx, payer, reason);
          return { reason };
        }
        debit.run(amount, payer, amount);
        credit.run(amount, payee, amount);
        insert.run(tx, payer, payee, amount, payerInfo, payeeInfo, Date.now());
        return entryResult(getEntry.get(tx));
      });
      check(!result.reason, result.reason, 409);
      return result;
    },
    issue(address, amount, tx) {
      check(amountOk(amount) && id(tx));
      return atomic(() => {
        const { receivingKey } = wallet(address);
        const previous = getEntry.get(tx);
        if (previous) {
          check(previous.payer === null && previous.payee === address && previous.amount === amount,
            'Issuance reference already used.', 409);
          return entryResult(previous);
        }
        check(!getRejection.get(tx), 'Issuance reference already used.', 409);
        const receipt = sealReceipt(receivingKey, network, tx, 'payee', { payer: null, payee: address, amount });
        check(credit.run(amount, address, amount).changes === 1, 'Recipient balance limit reached.', 409);
        insert.run(tx, null, address, amount, null, receipt, Date.now());
        return entryResult(getEntry.get(tx));
      });
    },
    account({ address, before, tx, expires, nonce, signature }) {
      check(Number.isSafeInteger(expires) && expires >= Date.now() && expires <= Date.now() + 60_000 &&
        id(nonce) && Number.isSafeInteger(before) && before > 0 && (tx === null || id(tx)));
      verify('account', wallet(address).signingKey, signature, [address, before, tx, expires, nonce]);
      return atomic(() => {
        const { balance } = wallet(address);
        const entry = tx === null ? undefined : getEntry.get(tx);
        const entries = tx === null ? activityPage.all(address, address, before) :
          entry && (entry.payer === address || entry.payee === address) ? [entry] : [];
        return { address, balance, ...page(entries) };
      }, false);
    },
    publicPage(after) {
      check(Number.isSafeInteger(after) && after >= 0);
      return page(ledgerPage.all(after));
    },
  };
}
