import { gcmsiv } from '@noble/ciphers/aes.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { amountOk, fixedHex, hex, id, random, serviceOrigin, signedBytes, unhex, utf8, walletId } from '../shared/protocol.js';
import { openReceipt, sealReceipt } from '../shared/receipts.js';

const vaultKey = (password, salt) => argon2idAsync(password, salt, { m: 65536, t: 3, p: 1, dkLen: 32 });
const vaultContext = ({ origin, network }) => signedBytes('vault', network, [origin]);
const decoder = new TextDecoder('utf-8', { fatal: true });

export async function api(origin, path, body) {
  const options = { credentials: 'omit', redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(15_000) };
  if (body !== undefined) {
    Object.assign(options, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  }
  const response = await fetch(origin + '/v1/' + path, options);
  const result = await response.json();
  if (!response.ok) {
    const error = new Error(result.error || 'The transfer server rejected the request.');
    error.status = response.status;
    throw error;
  }
  return result;
}

function validVault(value) {
  if (value?.version !== 1 || serviceOrigin(value.origin) !== value.origin || !id(value.network) ||
      !fixedHex(value.salt, 16) || !fixedHex(value.nonce, 12) || !fixedHex(value.ciphertext, 128 + 16)) {
    throw new Error('Invalid SWIFT wallet file.');
  }
  return value;
}

export async function createVault(origin, password) {
  if (password.length < 12 || password.length > 1024) throw new Error('Use a password between 12 and 1024 characters.');
  const service = await api(origin, 'network');
  if (service.protocol !== 1 || service.currency !== 'SCP' || !id(service.network)) throw new Error('Unknown SWIFT network.');
  const { network } = service;
  const salt = random(16);
  const nonce = random(12);
  const seed = random(128);
  const vault = { version: 1, origin, network, salt: hex(salt), nonce: hex(nonce) };
  const key = await vaultKey(password, salt);
  try {
    vault.ciphertext = hex(gcmsiv(key, nonce, vaultContext(vault)).encrypt(seed));
    return { vault, wallet: walletFromSeed(vault, seed) };
  } finally {
    key.fill(0);
    seed.fill(0);
  }
}

export async function unlockVault(input, password) {
  const vault = validVault(input);
  if (password.length > 1024) throw new Error('Password too long.');
  const key = await vaultKey(password, unhex(vault.salt));
  let seed;
  try {
    seed = gcmsiv(key, unhex(vault.nonce), vaultContext(vault)).decrypt(unhex(vault.ciphertext));
    return walletFromSeed(vault, seed);
  } catch {
    throw new Error('The wallet could not be unlocked. Check its password and file.');
  } finally {
    key.fill(0);
    seed?.fill(0);
  }
}

export function walletFromSeed({ origin, network }, seed) {
  const signing = ml_dsa87.keygen(seed.subarray(0, 32));
  const receiving = ml_kem1024.keygen(seed.subarray(32, 96));
  const pendingKey = seed.slice(96, 128);
  const signingKey = hex(signing.publicKey);
  const receivingKey = hex(receiving.publicKey);
  const address = walletId(signingKey, receivingKey);
  const sign = (operation, values) => hex(ml_dsa87.sign(signedBytes(operation, network, values), signing.secretKey));
  const pendingContext = signedBytes('pending', network, [address]);
  const request = (path, body) => api(origin, path, body);

  return {
    origin, network, address,
    lock() {
      signing.secretKey.fill(0);
      receiving.secretKey.fill(0);
      pendingKey.fill(0);
    },
    async register() {
      const service = await request('network');
      if (service.network !== network) throw new Error('This address now points to a different SWIFT network.');
      const result = await request('wallets', { signingKey, receivingKey,
        signature: sign('register', [address, signingKey, receivingKey]) });
      if (result.address !== address || result.network !== network) throw new Error('Wallet registration could not be verified.');
    },
    async prepare(payee, amount) {
      if (!id(payee) || payee === address || !amountOk(amount)) throw new Error('Check the recipient and enter a valid whole SCP amount.');
      const keys = await request('wallets/' + payee);
      if (keys.address !== payee || !fixedHex(keys.signingKey, ml_dsa87.lengths.publicKey) ||
          !fixedHex(keys.receivingKey, ml_kem1024.lengths.publicKey) ||
          walletId(keys.signingKey, keys.receivingKey) !== payee) throw new Error('Recipient keys do not match the wallet address.');
      const tx = hex(random(32));
      const record = { payer: address, payee, amount };
      const payerInfo = sealReceipt(receivingKey, network, tx, 'payer', record);
      const payeeInfo = sealReceipt(keys.receivingKey, network, tx, 'payee', record);
      return { tx, ...record, payerInfo, payeeInfo,
        signature: sign('transfer', [tx, address, payee, amount, payerInfo, payeeInfo]) };
    },
    async send(pending) {
      const receipt = await request('transfers', pending);
      if (receipt.tx !== pending.tx || !Number.isSafeInteger(receipt.seq) || receipt.seq < 1) {
        throw new Error('The transfer result could not be verified. Retry the same transfer.');
      }
      return receipt;
    },
    protectPending(pending) {
      const nonce = random(12);
      const plain = utf8.encode(JSON.stringify(pending));
      try {
        return hex(nonce) + hex(gcmsiv(pendingKey, nonce, pendingContext).encrypt(plain));
      } finally {
        plain.fill(0);
      }
    },
    restorePending(stored) {
      const bytes = unhex(stored);
      const plain = gcmsiv(pendingKey, bytes.subarray(0, 12), pendingContext).decrypt(bytes.subarray(12));
      try {
        return JSON.parse(decoder.decode(plain));
      } finally {
        plain.fill(0);
      }
    },
    async activity(before = Number.MAX_SAFE_INTEGER, tx = null) {
      const expires = Date.now() + 45_000;
      const nonce = hex(random(32));
      const result = await request('account', { address, before, tx, expires, nonce,
        signature: sign('account', [address, before, tx, expires, nonce]) });
      if (result.address !== address || !Number.isSafeInteger(result.balance) || result.balance < 0 ||
          !Array.isArray(result.entries)) throw new Error('Invalid account response.');
      return { balance: result.balance, more: result.more, entries: result.entries.map((entry) => {
        const outgoing = entry.payer === address;
        if (!outgoing && entry.payee !== address) throw new Error('Invalid account entry.');
        let verified = false;
        try {
          const side = outgoing ? 'payer' : 'payee';
          const record = openReceipt(receiving.secretKey, network, entry.tx, side, entry[side + 'Info']);
          verified = record.payer === entry.payer && record.payee === entry.payee && record.amount === entry.amount;
        } catch {
          // The official balance and entry are independent of the sender's receipt.
        }
        return { ...entry, verified };
      }) };
    },
  };
}
