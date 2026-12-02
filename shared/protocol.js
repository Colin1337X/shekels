import { sha3_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

export { bytesToHex as hex, hexToBytes as unhex };
export const utf8 = new TextEncoder();
export const random = (size) => crypto.getRandomValues(new Uint8Array(size));
export const id = (value) => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
export const maxAmount = 1_000_000_000;
export const amountOk = (value) => Number.isInteger(value) && value > 0 && value <= maxAmount;
export const fixedHex = (value, size) => typeof value === 'string' &&
  value.length === size * 2 && !/[^0-9a-f]/.test(value);

export function walletId(signingKey, receivingKey) {
  return bytesToHex(sha3_256(utf8.encode('swift-scp/v1/address:' + signingKey + receivingKey)));
}

export function signedBytes(operation, network, values) {
  return utf8.encode(JSON.stringify(['swift-scp/v1', operation, network, ...values]));
}

export function serviceOrigin(value) {
  const url = new URL(value);
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !(loopback && url.protocol === 'http:')) ||
      url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('Enter the HTTPS origin of the transfer server.');
  }
  return url.origin;
}
