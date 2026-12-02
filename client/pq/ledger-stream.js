const headerSize = 88;
const maximumSequence = 1 << 28;
export const memorySequenceLimit = 1 << 15;
const maximumPacket = 1053000;

function readU32(bytes, offset = 0) {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(offset, true);
}

function hex(bytes) { return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join(''); }

export async function scanLedgerPage(response, after, pinnedTip, scan, paged = true) {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Missing ledger page.');
  let chunk, offset = 0;
  let finished = false;

  async function take(length) {
    const bytes = new Uint8Array(length);
    let copied = 0;
    while (copied < length) {
      if (!chunk || offset === chunk.length) {
        const next = await reader.read();
        if (next.done) throw new Error('Incomplete ledger page.');
        chunk = next.value;
        offset = 0;
      }
      const size = Math.min(length - copied, chunk.length - offset);
      bytes.set(chunk.subarray(offset, offset + size), copied);
      copied += size;
      offset += size;
    }
    if (offset === chunk.length) chunk = undefined;
    return bytes;
  }

  try {
    const header = await take(headerSize);
    const seq = readU32(header), count = readU32(header, 4);
    if (seq > maximumSequence || after > seq || count !== Math.min(4, seq - after)) {
      throw new Error('Ledger page is incomplete.');
    }
    if (!paged && seq > memorySequenceLimit) {
      throw new Error('This ledger requires local wallet page storage. Open the wallet from HTTPS or localhost in a supported browser.');
    }
    const checkpoint = { seq, root: hex(header.subarray(8, 56)), history: hex(header.subarray(56, 88)) };
    if (pinnedTip && seq < pinnedTip.seq) throw new Error('The ledger tip moved backwards.');
    if (pinnedTip && seq === pinnedTip.seq && (checkpoint.root !== pinnedTip.root || checkpoint.history !== pinnedTip.history)) {
      throw new Error('The ledger tip changed during sync.');
    }
    const target = pinnedTip ?? checkpoint;
    for (let i = 0; i < count; i++) {
      const length = readU32(await take(4));
      if (length < 1 || length > maximumPacket) throw new Error('Invalid ledger packet size.');
      const packet = await take(length);
      if (after + i < target.seq) await scan(packet, after + i + 1);
    }
    if (chunk) throw new Error('Unexpected ledger page data.');
    for (;;) {
      const tail = await reader.read();
      if (tail.done) break;
      if (tail.value.length) throw new Error('Unexpected ledger page data.');
    }
    finished = true;
    return target;
  } finally {
    if (!finished) await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
