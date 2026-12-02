import { randomFillSync } from 'node:crypto';

export async function walletEngine(wasm) {
  let exports;
  const imports = { swift: {
    random(ptr, length) {
      randomFillSync(new Uint8Array(exports.memory.buffer, ptr, length));
      return 1;
    },
    storage_read: () => -1,
    storage_write: () => -1,
    storage_size: () => -1n,
    storage_truncate: () => 0,
    storage_flush: () => 0,
  } };
  exports = (await WebAssembly.instantiate(wasm, imports)).exports;
  return (command) => {
    const input = Buffer.from(JSON.stringify(command));
    const ptr = exports.swift_alloc(input.length);
    new Uint8Array(exports.memory.buffer, ptr, input.length).set(input);
    input.fill(0);
    const reply = exports.swift_call(ptr, input.length);
    const outputPtr = Number(reply >> 32n);
    const length = Number(reply & 0xffffffffn);
    const buffer = Buffer.from(exports.memory.buffer, outputPtr, length);
    try {
      const result = JSON.parse(buffer.toString());
      if (result.error) throw new Error(result.error);
      return result.value;
    } finally {
      buffer.fill(0);
      exports.swift_free(outputPtr, length);
    }
  };
}
