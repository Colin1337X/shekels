import { gcmsiv } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { fixedHex, hex, random, signedBytes, unhex, utf8 } from './protocol.js';

const recordSize = 512;
const decoder = new TextDecoder('utf-8', { fatal: true });
export const envelopeOk = (value) => fixedHex(value, ml_kem1024.lengths.cipherText + 12 + recordSize + 16);
const context = (network, tx, side) => signedBytes('receipt', network, [tx, side]);
const keyFor = (secret, aad) => hkdf(sha512, secret, undefined, aad, 32);

export function sealReceipt(publicKey, network, tx, side, record) {
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(unhex(publicKey));
  const nonce = random(12);
  const aad = context(network, tx, side);
  const key = keyFor(sharedSecret, aad);
  const plain = new Uint8Array(recordSize);
  try {
    const data = utf8.encode(JSON.stringify(record));
    if (data.length >= recordSize) throw new Error('Receipt too large.');
    plain.set(data);
    data.fill(0);
    return hex(cipherText) + hex(nonce) + hex(gcmsiv(key, nonce, aad).encrypt(plain));
  } finally {
    sharedSecret.fill(0);
    key.fill(0);
    plain.fill(0);
  }
}

export function openReceipt(secretKey, network, tx, side, envelope) {
  if (!envelopeOk(envelope)) throw new Error('Invalid receipt.');
  const bytes = unhex(envelope);
  const end = ml_kem1024.lengths.cipherText;
  const sharedSecret = ml_kem1024.decapsulate(bytes.subarray(0, end), secretKey);
  const aad = context(network, tx, side);
  const key = keyFor(sharedSecret, aad);
  let plain;
  try {
    plain = gcmsiv(key, bytes.subarray(end, end + 12), aad).decrypt(bytes.subarray(end + 12));
    const separator = plain.indexOf(0);
    if (separator < 1 || plain.subarray(separator).some(Boolean)) throw new Error('Invalid receipt.');
    return JSON.parse(decoder.decode(plain.subarray(0, separator)));
  } finally {
    sharedSecret.fill(0);
    key.fill(0);
    plain?.fill(0);
  }
}
