import { sha3_256 } from '@noble/hashes/sha3.js';
import { hex, serviceOrigin, utf8 } from '../../shared/protocol.js';
import { openLedgerCache, pagedCache } from './ledger-cache.js';
import { scanLedgerPage } from './ledger-stream.js';
import { advanceCheckpoint, importOutbox, readCheckpoint, readOutbox, removeOutbox, reserveOutbox, sameCheckpoint } from './state.js';

if (window.top !== window.self) {
  document.body.replaceChildren('Open the wallet in its own tab.');
  throw new Error('Framed wallet blocked.');
}

const el = (name) => document.getElementById(name);
const field = (form, name) => form.elements.namedItem(name);
const id = (value) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const addressOk = (value) => typeof value === 'string' && /^sw2_[A-Za-z0-9_-]{2198}$/.test(value);
const amountOk = (amount) => Number.isInteger(amount) && amount > 0 && amount <= 1_000_000_000;
const storage = 'swift.wallet.v2';
const stay = new Intl.NumberFormat();
const format = (amount) => stay.format(amount) + ' SHKL';
const transfer = el('transfer');
const intent = bridgeToken();
let bridge;
let cached = get(storage);
let mode = cached ? 'unlock' : 'home';
let vault, address, review, pending, receipt, summary;
let pendingTransfers = [];
let busy = false;
let ready = false;
let rebuildAvailable = false;
let action;
let worker;
let ledgerBackend;
let serial = 0;
const requests = new Map();

function get(key) { try { return localStorage.getItem(key); } catch { return null; } }
function store(key, value) { try { localStorage.setItem(key, value); return true; } catch { return false; } }
function remove(key) { try { localStorage.removeItem(key); } catch { /* Browser storage is optional for viewing. */ } }
function announce(message) { el('status').textContent = message; }
function markCacheError(error) {
  if (ledgerBackend?.paged && ['Wallet storage failed authentication.', 'The local wallet storage is inconsistent.'].includes(error.message)) {
    rebuildAvailable = true;
    ready = false;
  }
}
function lookup() { return storage + '.' + address; }
function setMode(next) { mode = next; update(); }
function addressFingerprint(value) { return hex(sha3_256(utf8.encode(value))).slice(0, 16).match(/.{4}/g).join('-'); }

function operationSignal(ms) {
  const timeout = AbortSignal.timeout(ms);
  if (!action) return timeout;
  if (AbortSignal.any) return AbortSignal.any([action.signal, timeout]);
  const combined = new AbortController();
  const forward = (event) => combined.abort(event.target.reason);
  action.signal.throwIfAborted();
  for (const signal of [action.signal, timeout]) signal.addEventListener('abort', forward, { once: true, signal: combined.signal });
  return combined.signal;
}

function bridgeToken() {
  if (!__CHAFF_ORIGIN__ || !window.opener || location.origin === __CHAFF_ORIGIN__) return undefined;
  const args = new URLSearchParams(location.hash.slice(1));
  const token = args.get('token');
  if (!id(token) || args.size !== 1) return undefined;
  history.replaceState(null, '', location.pathname + location.search);
  return token;
}

function readBridge({ kind, network, ref, tag, amount }) {
  if (!['address', 'transfer', 'verify'].includes(kind) ||
      (kind === 'transfer' && (!id(network) || !addressOk(ref))) ||
      (kind === 'verify' && (!id(network) || !id(ref) || !id(tag) || !amountOk(amount)))) return undefined;
  return { token: intent, kind, network, ref, tag, amount };
}

function openWorker() {
  if (worker) return worker;
  if (__WORKER_SOURCE__) {
    const url = URL.createObjectURL(new Blob([__WORKER_SOURCE__], { type: 'text/javascript' }));
    worker = new Worker(url);
    URL.revokeObjectURL(url);
  } else {
    worker = new Worker('./wallet-worker.js');
  }
  const engine = worker;
  engine.addEventListener('message', ({ data }) => {
    if (engine !== worker) return;
    const resolver = requests.get(data.id);
    if (!resolver) return;
    requests.delete(data.id);
    if (data.error) resolver.reject(new Error(data.error));
    else resolver.resolve(data.value);
  });
  engine.addEventListener('error', () => {
    if (engine !== worker) return;
    for (const resolver of requests.values()) resolver.reject(new Error('The local wallet engine could not start.'));
    requests.clear();
    worker?.terminate();
    worker = undefined;
    ledgerBackend = undefined;
    ready = false;
  });
  return worker;
}

function rpc(command, packet) {
  action?.signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const id = ++serial;
    const engine = openWorker();
    requests.set(id, { resolve, reject });
    try {
      if (packet) engine.postMessage({ id, command, packet }, [packet.buffer]);
      else engine.postMessage({ id, command });
    } catch (error) {
      requests.delete(id);
      reject(error);
    }
  });
}

async function postToChaff(text) {
  if (!bridge || !window.opener || window.opener.closed) throw new Error('The original Chaff tab is unavailable.');
  const opener = window.opener;
  const channel = bridge;
  const signal = operationSignal(5000);
  await new Promise((resolve, reject) => {
    const accepted = (event) => {
      if (event.origin !== __CHAFF_ORIGIN__ || event.source !== opener ||
          event.data?.type !== 'swift-shkl/v2-ack' || event.data.token !== channel.token) return;
      window.removeEventListener('message', accepted);
      resolve();
    };
    window.addEventListener('message', accepted, { signal });
    signal.addEventListener('abort', () => reject(new Error('Chaff did not acknowledge the result. You can still copy it from this wallet.')), { once: true });
    opener.postMessage({ type: 'swift-shkl/v2', token: channel.token, text }, __CHAFF_ORIGIN__);
  });
  announce('Returned to Chaff. Review and send it in the conversation.');
  window.close();
}

function addressText() { return ['swift-shkl', 2, 'address', vault.network, address].join(':'); }
function receiptText(value = receipt) { return ['swift-shkl', 2, 'receipt', vault.network, value.tx, value.tag ?? value.receipt, value.amount].join(':'); }

function update() {
  const unlocked = Boolean(address);
  el('access').hidden = unlocked;
  el('account').hidden = !unlocked;
  el('connection').textContent = ready ? 'Ledger verified' : unlocked ? 'Wallet open' : 'Wallet locked';
  el('connection-dot').classList.toggle('ready', ready);
  el('unlock').hidden = mode !== 'unlock';
  el('create').hidden = mode !== 'create';
  el('start-actions').hidden = mode !== 'home';
  el('back').hidden = mode === 'home' || Boolean(cached);
  el('import-label').hidden = Boolean(cached);
  el('paste-panel').hidden = Boolean(cached);
  el('choose-file').hidden = !cached;
  if (!unlocked) return;
  el('balance').textContent = ready ? stay.format(summary.balance) : '—';
  el('rebuild-cache').hidden = !rebuildAvailable;
  el('address').value = address;
  el('network').textContent = 'Network ' + vault.network.slice(0, 12) + ' · ' + new URL(vault.origin).host;
  el('share').hidden = bridge?.kind !== 'address';
  el('send-panel').hidden = bridge?.kind === 'verify';
  el('review').disabled = busy || !ready || Boolean(review || pending);
  el('review-panel').hidden = !review;
  el('pending').hidden = !pending;
  el('pending-text').textContent = pending ? 'Pending ' + format(pending.amount) + ' · ' + pending.tx : '';
  el('pending-list').replaceChildren(...(pendingTransfers.length > 1 ? pendingTransfers.map((item) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = 'Select transfer ' + item.tx.slice(0, 12);
    button.disabled = busy || item.tx === pending?.tx;
    button.addEventListener('click', () => { pending = item; update(); });
    return button;
  }) : []));
  el('receipt').hidden = !receipt;
  el('receipt-value').value = receipt ? receiptText() : '';
  el('share-receipt').hidden = bridge?.kind !== 'transfer' || !receipt ||
    vault.network !== bridge.network || receipt.combined || receipt.address !== bridge.ref;
  el('combine-panel').hidden = Boolean(bridge) || !ready || summary.notes < 2 || Boolean(review || pending);
}

async function run(work) {
  if (busy) return;
  const owner = new AbortController();
  action = owner;
  busy = true;
  document.querySelector('main').setAttribute('aria-busy', 'true');
  for (const button of document.querySelectorAll('button')) if (button.id !== 'lock') button.disabled = true;
  try { await work(); }
  catch (error) {
    if (!owner.signal.aborted) {
      markCacheError(error);
      announce(error.message || 'Wallet action failed.');
    }
  }
  finally {
    action = undefined;
    busy = false;
    document.querySelector('main').removeAttribute('aria-busy');
    for (const button of document.querySelectorAll('button')) button.disabled = false;
    update();
  }
}

async function request(origin, route, packet) {
  const options = { credentials: 'omit', cache: 'no-store', redirect: 'error', signal: operationSignal(30_000) };
  if (packet) Object.assign(options, { method: 'POST', body: packet, headers: { 'Content-Type': 'application/octet-stream' } });
  let response;
  try { response = await fetch(origin + '/v2/' + route, options); }
  catch { throw new Error('Could not connect to the SWIFT-PQ transfer server.'); }
  if (!response.ok) {
    const data = await readJson(response).catch(() => ({}));
    const error = new Error(data.error || 'The server could not complete the request.');
    error.status = response.status;
    throw error;
  }
  return response;
}

async function readBytes(response, maximum) {
  const reader = response.body?.getReader();
  if (!reader) return new Uint8Array();
  let total = 0;
  const chunks = [];
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > maximum) {
        await reader.cancel();
        throw new Error('The transfer server response is too large.');
      }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  return bytes;
}

async function readJson(response) { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await readBytes(response, 16384))); }

async function network(origin) {
  const data = await readJson(await request(origin, 'network'));
  if (data.protocol !== 2 || data.currency !== 'SHKL' || !id(data.network) ||
      typeof data.treasury !== 'string' || !/^[a-f0-9]{5184}$/.test(data.treasury)) throw new Error('Unknown SWIFT-PQ network.');
  return data;
}

function fromBase64(text) { return Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), (byte) => byte.charCodeAt(0)); }

function renderActivity() {
  const target = el('activity');
  const labels = { issued: 'Issued', received: 'Received', sent: 'Sent', combined: 'Notes combined' };
  const rows = summary.activity.map((entry) => {
    const row = document.createElement('li');
    const label = document.createElement('span');
    const amount = document.createElement('strong');
    const reference = document.createElement('small');
    label.textContent = labels[entry.kind] || 'Transfer';
    const sign = entry.kind === 'sent' ? '−' : '+';
    amount.textContent = entry.kind === 'combined' ? '' : sign + format(entry.amount);
    reference.textContent = entry.tx;
    row.append(label, amount, reference);
    if (entry.kind === 'sent' && bridge?.kind !== 'verify') {
      const copyReceipt = document.createElement('button');
      copyReceipt.type = 'button';
      copyReceipt.textContent = 'Copy receipt';
      copyReceipt.setAttribute('aria-label', 'Copy receipt for transfer ' + entry.tx);
      copyReceipt.addEventListener('click', () => void run(async () => {
        const historical = await rpc({ op: 'export_receipt', tx: entry.tx });
        receipt = historical;
        update();
        await copy('receipt-value', receiptText());
      }));
      row.append(copyReceipt);
    }
    return row;
  });
  target.replaceChildren(...rows);
  el('empty').hidden = Boolean(rows.length);
}

async function verifyBridge() {
  if (bridge?.kind !== 'verify') return;
  const target = el('receipt-check');
  target.hidden = false;
  if (bridge.network !== vault.network) {
    target.textContent = 'This receipt belongs to a different SWIFT network.';
    return;
  }
  try {
    const entry = await rpc({ op: 'receipt', tx: bridge.ref, tag: bridge.tag, amount: bridge.amount });
    target.textContent = (entry.kind === 'received' ? 'Received ' : 'Sent ') + format(entry.amount) +
      ' · Shielded receipt verified for this wallet · ' + entry.tx;
  } catch (error) { markCacheError(error); target.textContent = error.message; }
}

async function openLedgerBackend() {
  if (ledgerBackend) return;
  const scope = hex(sha3_256(utf8.encode(address)));
  const backend = await openLedgerCache({ rpc, readCheckpoint, wallet: address, scope, signal: action.signal });
  action.signal.throwIfAborted();
  ledgerBackend = backend;
}

async function sync() {
  ready = false;
  update();
  await openLedgerBackend();
  const metadata = await network(vault.origin);
  if (metadata.network !== vault.network || metadata.treasury !== vault.treasury) throw new Error('The transfer server identity changed.');
  const wallet = address;
  const origin = vault.origin;
  const legacy = get(lookup() + '.checkpoint');
  const legacyCheckpoint = legacy ? JSON.parse(legacy) : undefined;
  for (let attempt = 0; attempt < 3; attempt++) {
    const stored = await readCheckpoint(wallet);
    action.signal.throwIfAborted();
    await rpc({ op: 'begin_scan' });
    let finished = false;
    try {
      let next = (await rpc({ op: 'summary' })).seq;
      let target;
      do {
        const response = await request(origin, 'ledger?after=' + next);
        target = await scanLedgerPage(response, next, target, async (packet, expected) => {
          next = (await rpc({ op: 'scan' }, packet)).seq;
          if (next !== expected) throw new Error('The wallet did not verify the expected ledger position.');
        }, ledgerBackend.paged);
      } while (next < target.seq);
      if (!sameCheckpoint(await rpc({ op: 'checkpoint', seq: target.seq }), target)) {
        throw new Error('The verified ledger history does not match the published tip.');
      }
      if (stored && (stored.seq > target.seq || !sameCheckpoint(await rpc({ op: 'checkpoint', seq: stored.seq }), stored))) {
        throw new Error('The server returned a conflicting ledger history.');
      }
      if (legacyCheckpoint && (legacyCheckpoint.seq > target.seq || await rpc({ op: 'root', seq: legacyCheckpoint.seq }) !== legacyCheckpoint.root)) {
        throw new Error('The server returned a history that conflicts with the previous wallet checkpoint.');
      }
      const verifiedSummary = await rpc({ op: 'summary' });
      const candidate = { ...target, cache: stored?.cache };
      if (ledgerBackend.paged) {
        // The wallet flushes its page files before sealing the root, then keeps that root staged through the checkpoint update.
        if (!ledgerBackend.restored || !pagedCache(candidate.cache) || !sameCheckpoint(candidate.cache.checkpoint, target)) {
          const sealed = await rpc({ op: 'snapshot', checkpoint: target });
          candidate.cache = { checkpoint: target, sealed };
          if (!pagedCache(candidate.cache)) throw new Error('Could not save the verified ledger pages.');
        }
      } else if (!candidate.cache || (!pagedCache(candidate.cache) && target.seq - (candidate.cache.checkpoint?.seq ?? -16) >= 16)) {
        const sealed = await rpc({ op: 'snapshot', checkpoint: target }).catch(() => null);
        if (sealed) candidate.cache = { checkpoint: target, sealed };
      }
      action.signal.throwIfAborted();
      let advanced;
      try { advanced = await advanceCheckpoint(wallet, stored, candidate); }
      catch (error) {
        if (ledgerBackend.paged || candidate.cache === stored?.cache) throw error;
        action.signal.throwIfAborted();
        advanced = await advanceCheckpoint(wallet, stored, { ...target, cache: stored?.cache });
      }
      if (!advanced) continue;
      await rpc({ op: 'finish_scan', commit: true });
      finished = true;
      if (ledgerBackend.paged) ledgerBackend.restored = true;
      summary = verifiedSummary;
      ready = true;
      rebuildAvailable = false;
      if (legacy && get(lookup() + '.checkpoint') === legacy) remove(lookup() + '.checkpoint');
      renderActivity();
      await verifyBridge();
      update();
      return;
    } finally {
      if (!finished && !action.signal.aborted) await rpc({ op: 'finish_scan', commit: false });
    }
  }
  throw new Error('Another wallet window advanced the checkpoint. Sync again.');
}

async function refreshOutbox({ migrate = false } = {}) {
  const stagedWallet = address;
  const legacyKey = lookup() + '.pending';
  const legacy = migrate && get(legacyKey);
  if (legacy) {
    const value = await rpc({ op: 'restore', value: legacy });
    await importOutbox({ wallet: stagedWallet, tx: value.tx, sealed: legacy });
    if (get(legacyKey) === legacy) remove(legacyKey);
  }
  const records = await readOutbox(stagedWallet);
  action.signal.throwIfAborted();
  pendingTransfers = await Promise.all(records.map(async ({ tx, sealed }) => {
    const value = await rpc({ op: 'restore', value: sealed });
    if (tx !== value.tx) throw new Error('A stored transfer has an inconsistent ID.');
    return value;
  }));
  pending = pendingTransfers.find((value) => value.tx === pending?.tx) ?? pendingTransfers[0];
}

async function enter(nextVault, nextAddress, created) {
  action.signal.throwIfAborted();
  vault = nextVault;
  address = nextAddress;
  const json = JSON.stringify(vault);
  el('backup-text').value = json;
  if (store(storage, json)) cached = json;
  if (bridge?.kind === 'transfer' && bridge.network === vault.network) {
    field(transfer, 'payee').value = bridge.ref;
    field(transfer, 'payee').readOnly = true;
  }
  await refreshOutbox({ migrate: true });
  action.signal.throwIfAborted();
  update();
  announce('Verifying the ledger…');
  await sync();
  announce(created ? 'Wallet created. Save an encrypted backup.' : 'Wallet unlocked.');
}

function listen(id, action) { el(id).addEventListener('click', () => void run(action)); }
function form(id, action) {
  el(id).addEventListener('submit', (event) => { event.preventDefault(); void run(() => action(event.currentTarget)); });
}

listen('start-create', () => setMode('create'));
listen('start-import', () => setMode('unlock'));
listen('back', () => setMode('home'));
listen('choose-file', () => { cached = null; setMode('home'); });
form('create', async (form) => {
  const origin = serviceOrigin(field(form, 'origin').value);
  const pin = field(form, 'networkPin').value.trim().toLowerCase();
  const password = field(form, 'password').value;
  const confirmation = field(form, 'confirm').value;
  field(form, 'password').value = field(form, 'confirm').value = '';
  if (password !== confirmation) throw new Error('The passwords must match.');
  if (!/^sw2pin:[a-f0-9]{64}:[a-f0-9]{64}$/.test(pin)) throw new Error('Enter the network trust pin from your operator.');
  const config = await network(origin);
  const result = await rpc({ op: 'create', origin, network: config.network, treasury: config.treasury, password, pin });
  await enter(result.vault, result.address, true);
});
form('unlock', async (form) => {
  const password = field(form, 'password').value;
  field(form, 'password').value = '';
  const file = el('import').files[0];
  const paste = el('paste').value.trim();
  const raw = cached || paste || (file?.size <= 12000 && await file.text());
  if (!raw) throw new Error('Choose an encrypted wallet backup.');
  let imported;
  try {
    imported = JSON.parse(raw);
    if (imported.version !== 2 || serviceOrigin(imported.origin) !== imported.origin) throw new Error();
  } catch { throw new Error('Choose a valid SWIFT-PQ backup. Earlier ledger wallets use a separate client.'); }
  const result = await rpc({ op: 'open', vault: imported, password });
  el('paste').value = el('import').value = '';
  await enter(imported, result.address, false);
});

form('transfer', (form) => {
  if (!ready || pending || review) return;
  const recipient = field(form, 'payee').value.trim();
  const amount = Number(field(form, 'amount').value);
  if (!addressOk(recipient) || !amountOk(amount)) throw new Error('Check the recipient address and whole SHKL amount.');
  if (bridge?.kind === 'transfer' && (vault.network !== bridge.network || recipient !== bridge.ref)) {
    throw new Error('The recipient or network differs from the address shared in Chaff.');
  }
  review = { recipient, amount };
  el('review-text').textContent = 'Send ' + format(amount) + ' to wallet ' + addressFingerprint(recipient) + '?';
});
listen('combine', () => {
  review = { combined: true };
  el('review-text').textContent = 'Combine two notes in this wallet? The balance stays the same.';
});
listen('cancel', () => { review = undefined; });

async function settlePending(wallet, attempted) {
  const outcome = await rpc({ op: 'pending_outcome', pending: attempted });
  if (outcome.state === 'pending') return false;
  await removeOutbox(wallet, attempted.tx);
  action.signal.throwIfAborted();
  await refreshOutbox();
  if (outcome.state === 'conflicted') {
    throw new Error('The verified ledger spent an input in a different transaction. This transfer cannot be included in that history.');
  }
  if (!attempted.combined) receipt = attempted;
  field(transfer, 'amount').value = '';
  if (bridge?.kind !== 'transfer') field(transfer, 'payee').value = '';
  announce(attempted.combined ? 'Notes combined.' : 'Sent ' + format(attempted.amount) + '.');
  return true;
}

async function sendPending() {
  if (!pending) return;
  const attempted = pending;
  const wallet = address;
  const origin = vault.origin;
  const config = await network(origin);
  if (config.network !== vault.network || config.treasury !== vault.treasury) throw new Error('The transfer server identity changed.');
  if (ready && await settlePending(wallet, attempted)) return;
  try {
    await readJson(await request(origin, 'transactions', fromBase64(attempted.packet)));
  } catch {
    // A response alone cannot prove that the packet did or did not commit.
    action.signal.throwIfAborted();
  }
  await sync();
  if (!await settlePending(wallet, attempted)) {
    throw new Error('The transfer is not confirmed in the verified ledger. Retry the original packet. Reference ' + attempted.tx);
  }
}

listen('send', async () => {
  if (!review || pending || !ready) return;
  const wallet = address;
  await refreshOutbox({ migrate: true });
  if (pending) {
    review = undefined;
    throw new Error('A transfer is already pending for this wallet.');
  }
  announce('Generating the shielded transfer proof on this device…');
  const result = await rpc(review.combined ? { op: 'combine' } :
    { op: 'prepare', address: review.recipient, amount: review.amount });
  if (!await reserveOutbox({ wallet, tx: result.pending.tx, sealed: result.sealed })) {
    await refreshOutbox();
    review = undefined;
    throw new Error('Another wallet window recorded a pending transfer.');
  }
  action.signal.throwIfAborted();
  pending = result.pending;
  pendingTransfers = [pending];
  review = undefined;
  await sendPending();
});
listen('retry', sendPending);
listen('refresh', async () => { announce('Verifying the ledger…'); await sync(); announce('Ledger verified.'); });
listen('rebuild-cache', async () => {
  if (!rebuildAvailable) return;
  const wallet = address;
  const stored = await readCheckpoint(wallet);
  action.signal.throwIfAborted();
  if (stored?.cache && !(await advanceCheckpoint(wallet, stored, { ...stored, cache: undefined }))) {
    throw new Error('Another wallet window updated local storage. Sync again.');
  }
  action.signal.throwIfAborted();
  cached = JSON.stringify(vault);
  lock();
  announce('Unlock again to rebuild ledger pages from the verified history.');
});
listen('share', () => postToChaff(addressText()));
listen('share-receipt', () => postToChaff(receiptText()));

async function copy(id, text) {
  el(id).select();
  try { await navigator.clipboard.writeText(text); announce('Copied.'); }
  catch { announce('The text is selected. Use your device’s copy command.'); }
}
listen('copy-address', () => copy('address', address));
listen('copy-receipt', () => copy('receipt-value', receiptText()));
listen('copy-backup', () => copy('backup-text', JSON.stringify(vault)));
listen('backup', () => {
  const url = URL.createObjectURL(new Blob([JSON.stringify(vault)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'swift-pq-' + address.slice(-12) + '.json';
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

function lock() {
  action?.abort();
  for (const resolver of requests.values()) resolver.reject(new Error('The wallet was locked.'));
  requests.clear();
  worker?.terminate();
  worker = undefined;
  ledgerBackend = undefined;
  ready = false;
  rebuildAvailable = false;
  address = vault = pending = receipt = review = summary = undefined;
  pendingTransfers = [];
  mode = cached ? 'unlock' : 'home';
  el('activity').replaceChildren();
  el('address').value = el('receipt-value').value = el('backup-text').value = '';
  el('backup-panel').open = false;
  el('receipt-check').hidden = true;
  transfer.reset();
  field(transfer, 'payee').readOnly = false;
  announce('Wallet locked.');
}
el('lock').addEventListener('click', () => { lock(); update(); });
window.addEventListener('pagehide', () => { lock(); update(); });

if (intent) {
  const banner = el('bridge');
  banner.hidden = false;
  banner.textContent = 'Connecting to Chaff…';
  const linked = (event) => {
    if (event.origin !== __CHAFF_ORIGIN__ || event.source !== window.opener ||
        event.data?.type !== 'swift-shkl/v2-request' || event.data.token !== intent) return;
    const request = readBridge(event.data);
    if (!request) return;
    window.removeEventListener('message', linked);
    bridge = request;
    banner.textContent = {
      address: 'Chaff requested your SHKL receiving address.',
      transfer: 'Chaff opened a transfer. Confirm the recipient and amount in your wallet.',
      verify: 'Chaff opened a shielded receipt. Unlock the wallet to verify it.',
    }[bridge.kind];
    update();
  };
  window.addEventListener('message', linked);
  window.opener.postMessage({ type: 'swift-shkl/v2-ready', token: intent }, __CHAFF_ORIGIN__);
  setTimeout(() => {
    if (bridge) return;
    window.removeEventListener('message', linked);
    banner.textContent = 'The Chaff handoff could not be verified. Open the wallet again from the conversation.';
  }, 5000);
}
update();
