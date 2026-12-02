import { PageStorage } from './page-storage.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const decodeBase64 = (text) => Uint8Array.from(atob(text), (byte) => byte.charCodeAt(0));
let instance;
let pageScope;
let pagesAttached = false;
const pages = new PageStorage(() => instance.memory);
const loading = WebAssembly.instantiate(decodeBase64(__WASM_BASE64__), {
  swift: {
    ...pages.imports,
    random(ptr, length) {
      if (!instance || length > 65536) return 0;
      crypto.getRandomValues(new Uint8Array(instance.memory.buffer, ptr, length));
      return 1;
    },
  },
}).then(({ instance: wasm }) => { instance = wasm.exports; });

function encodePacket(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 8192) binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function call(command, packet) {
  const binary = packet && instance.swift_scan;
  const input = binary ? packet : encoder.encode(JSON.stringify(packet ? { op: 'scan', packets: [encodePacket(packet)] } : command));
  const ptr = instance.swift_alloc(input.length);
  new Uint8Array(instance.memory.buffer, ptr, input.length).set(input);
  input.fill(0);
  if (packet && !binary) packet.fill(0);
  const result = binary ? instance.swift_scan(ptr, input.length) : instance.swift_call(ptr, input.length);
  const resultPtr = Number(result >> 32n);
  const size = Number(result & 0xffffffffn);
  try {
    return JSON.parse(decoder.decode(new Uint8Array(instance.memory.buffer, resultPtr, size)));
  } finally {
    new Uint8Array(instance.memory.buffer, resultPtr, size).fill(0);
    instance.swift_free(resultPtr, size);
  }
}

function closePages() {
  pages.close();
  pageScope = undefined;
  pagesAttached = false;
}

async function openPages(scope) {
  if (pageScope && pageScope !== scope) throw new Error('Wallet storage scope changed.');
  const state = pageScope ? 'open' : await pages.open(navigator.storage, scope);
  if (state !== 'open') return { value: { paged: false, reason: state } };
  pageScope = scope;
  return { value: { paged: true } };
}

function attachPages({ scope, ...request }) {
  if (!pageScope || pageScope !== scope || pagesAttached) throw new Error('The wallet page files are not ready to attach.');
  try {
    const response = call(request);
    if (response.error) return response;
    if (__SWIFT_BOUNDARY_FIXTURE__ && !response.value.restored) {
      const fixture = call({ op: 'bootstrap_boundary', ...__SWIFT_BOUNDARY_FIXTURE__ });
      if (fixture.error) {
        call({ op: 'lock' });
        return fixture;
      }
    }
    pagesAttached = true;
    return response;
  } finally {
    if (!pagesAttached) closePages();
  }
}

async function handle({ id, command, packet }) {
  try {
    await loading;
    let response;
    if (command.op === 'open_storage') response = await openPages(command.scope);
    else if (command.op === 'attach_storage') response = attachPages(command);
    else if (command.op === 'close_storage') {
      if (pageScope === command.scope && !pagesAttached) closePages();
      response = { value: null };
    } else {
      response = call(command, packet);
      if (command.op === 'lock') closePages();
    }
    self.postMessage({ id, ...response });
  } catch (error) {
    console.error('SWIFT-PQ wallet engine', error);
    self.postMessage({ id, error: 'The local wallet engine could not complete this operation.' });
  }
}

let queue = Promise.resolve();
self.addEventListener('message', ({ data }) => {
  queue = queue.then(() => handle(data));
});
