import { amountOk, id, serviceOrigin } from '../shared/protocol.js';
import { createVault, unlockVault } from './wallet.js';

if (window.top !== window.self) {
  document.body.replaceChildren('Open the SWIFT wallet in its own tab.');
  throw new Error('Framed wallet blocked.');
}

const element = (id) => document.getElementById(id);
const announce = (message) => { element('status').textContent = message; };
const value = (form, name) => form.elements.namedItem(name);
const storage = 'swift.wallet.v1';
const get = (key) => { try { return localStorage.getItem(key); } catch { return null; } };
const save = (key, data) => { try { localStorage.setItem(key, data); return true; } catch { return false; } };
const remove = (key) => { try { localStorage.removeItem(key); } catch { /* Storage is optional. */ } };
const pendingPrefix = () => storage + '.pending.' + wallet.network + '.' + wallet.address + '.';
const pendingSlot = (tx) => pendingPrefix() + tx;
function recoverPending() {
  let key;
  try {
    key = Object.keys(localStorage).find((candidate) => candidate.startsWith(pendingPrefix()));
  } catch { return undefined; }
  const encrypted = key && get(key);
  return encrypted ? wallet.restorePending(encrypted) : undefined;
}
const number = new Intl.NumberFormat();
const format = (amount) => number.format(amount) + ' SCP';
const date = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const transfer = element('transfer');
const bridge = readBridge();
let vault, wallet, review, pending, receipt, lastSeq, busy = false, registered = false;
let cached = get(storage);

function readBridge() {
  if (!__CHAFF_ORIGIN__ || !window.opener) return undefined;
  const fields = new URLSearchParams(location.hash.slice(1));
  const token = fields.get('token');
  const kind = fields.get('kind');
  const network = fields.get('network');
  const ref = fields.get('ref');
  if (!id(token) || !['address', 'transfer', 'verify'].includes(kind)) return undefined;
  if (kind !== 'address' && (!id(network) || !id(ref))) return undefined;
  history.replaceState(null, '', location.pathname + location.search);
  const payer = fields.get('payer');
  const payee = fields.get('payee');
  const amount = Number(fields.get('amount'));
  if (kind === 'verify' && (!id(payer) || !id(payee) || !amountOk(amount))) return undefined;
  return { token, kind, network, ref, payer, payee, amount };
}

function postToChaff(text) {
  if (!bridge || !window.opener || window.opener.closed) throw new Error('The original Chaff tab is unavailable. Copy the result to share it.');
  window.opener.postMessage({ type: 'swift-scp/v1', token: bridge.token, text }, __CHAFF_ORIGIN__);
  announce('Returned to Chaff. Review and send the message there.');
  window.close();
}

function addressText() {
  return ['swift-scp', '1', 'address', wallet.network, wallet.address].join(':');
}

function receiptText() {
  return ['swift-scp', '1', 'receipt', wallet.network, receipt.tx, receipt.payer, receipt.payee, receipt.amount].join(':');
}

function update() {
  const open = Boolean(wallet);
  element('access').hidden = open;
  element('account').hidden = !open;
  element('import-label').hidden = Boolean(cached);
  element('paste-panel').hidden = Boolean(cached);
  element('choose-file').hidden = !cached;
  element('create-panel').hidden = Boolean(cached);
  if (!open) return;
  element('address').value = wallet.address;
  element('network').textContent = wallet.origin + ' · ' + wallet.network.slice(0, 12);
  element('share').hidden = !registered || bridge?.kind !== 'address';
  element('send-panel').hidden = bridge?.kind === 'verify';
  element('review').disabled = !registered || Boolean(pending || review);
  element('review-panel').hidden = !review;
  element('pending').hidden = !pending;
  if (pending) element('pending-text').textContent = 'Pending ' + format(pending.amount) + ' to ' + pending.payee + ' · ' + pending.tx;
  element('receipt').hidden = !receipt;
  if (receipt) element('receipt-value').value = receiptText();
  element('share-receipt').hidden = bridge?.kind !== 'transfer' || !receipt ||
    receipt.payee !== bridge.ref || wallet.network !== bridge.network;
}

async function run(action) {
  if (busy) return;
  busy = true;
  document.querySelector('main').setAttribute('aria-busy', 'true');
  for (const button of document.querySelectorAll('button')) button.disabled = true;
  try {
    await action();
  } catch (error) {
    announce(error.message || 'The wallet action failed.');
  } finally {
    busy = false;
    document.querySelector('main').removeAttribute('aria-busy');
    for (const button of document.querySelectorAll('button')) button.disabled = false;
    update();
  }
}

function renderEntries(entries) {
  for (const entry of entries) {
    const outgoing = entry.payer === wallet.address;
    const item = document.createElement('li');
    item.textContent = (outgoing ? 'Sent ' : entry.payer ? 'Received ' : 'Issued ') + format(entry.amount);
    const detail = document.createElement('span');
    detail.textContent = date.format(entry.created) + ' · ' + entry.tx + ' · ' +
      (entry.verified ? 'Encrypted receipt verified' : 'Encrypted receipt unavailable or mismatched');
    item.append(detail);
    element('activity').append(item);
  }
}

async function refresh(older = false) {
  if (!registered) {
    await wallet.register();
    registered = true;
  }
  const result = await wallet.activity(older ? lastSeq : undefined);
  if (!older) element('activity').replaceChildren();
  renderEntries(result.entries);
  if (result.entries.length) lastSeq = result.entries.at(-1).seq;
  element('balance').textContent = format(result.balance);
  element('empty').hidden = Boolean(element('activity').children.length);
  element('more').hidden = !result.more;
  if (bridge?.kind === 'verify' && !older) {
    const check = element('receipt-check');
    check.hidden = false;
    check.textContent = 'Checking the transfer reference…';
    if (wallet.network !== bridge.network) {
      check.textContent = 'This transfer belongs to a different SWIFT network.';
      return;
    }
    const match = (await wallet.activity(undefined, bridge.ref)).entries[0];
    const matchesShare = match?.payer === bridge.payer && match?.payee === bridge.payee && match?.amount === bridge.amount;
    check.textContent = match && !matchesShare ? 'The shared details do not match the ledger entry for ' + match.tx : match
      ? (match.payer === wallet.address ? 'Sent ' : 'Received ') + format(match.amount) + ' · ' +
        (match.verified ? 'Encrypted receipt verified' : 'Ledger entry confirmed. Encrypted receipt mismatch.') + ' · ' + match.tx
      : 'This transfer reference is absent from this wallet’s account history.';
  }
}

async function enter(nextVault, nextWallet, remember, created = false) {
  vault = nextVault;
  wallet = nextWallet;
  if (remember && save(storage, JSON.stringify(vault))) cached = JSON.stringify(vault);
  pending = recoverPending();
  if (bridge?.kind === 'transfer' && wallet.network === bridge.network) value(transfer, 'payee').value = bridge.ref;
  update();
  await refresh();
  announce(created ? 'Wallet created. Download an encrypted backup and keep its password.' : 'Wallet unlocked.');
}

function bindForm(form, action) {
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    if (!busy) void run(() => action(form));
  });
}

bindForm(element('create'), async (form) => {
  const password = value(form, 'password').value;
  const confirm = value(form, 'confirm').value;
  value(form, 'password').value = '';
  value(form, 'confirm').value = '';
  if (password !== confirm) throw new Error('The passwords must match.');
  const created = await createVault(serviceOrigin(value(form, 'origin').value), password);
  await enter(created.vault, created.wallet, true, true);
});

bindForm(element('unlock'), async (form) => {
  const password = value(form, 'password').value;
  value(form, 'password').value = '';
  const file = element('import').files[0];
  const pasted = element('paste').value.trim();
  if (!cached && !pasted && (!file || file.size > 4096)) throw new Error('Choose a wallet file or paste an encrypted backup.');
  let imported;
  try {
    imported = JSON.parse(cached ?? (pasted || await file.text()));
  } catch {
    throw new Error('Invalid encrypted wallet file.');
  }
  await enter(imported, await unlockVault(imported, password), !cached);
  element('paste').value = '';
  element('import').value = '';
});

bindForm(transfer, async (form) => {
  if (pending || !registered) return;
  const payee = value(form, 'payee').value.trim().toLowerCase();
  const amount = Number(value(form, 'amount').value);
  if (!id(payee) || payee === wallet.address || !amountOk(amount)) throw new Error('Check the recipient and whole SCP amount.');
  if (bridge?.kind === 'transfer' && (wallet.network !== bridge.network || payee !== bridge.ref)) {
    throw new Error('The recipient or network does not match the wallet address shared in Chaff.');
  }
  review = { payee, amount };
  element('review-text').textContent = 'Send ' + format(amount) + ' to ' + payee + '?';
  update();
  element('send').disabled = false;
  element('send').focus();
});

function click(id, action) { element(id).addEventListener('click', () => void run(action)); }

async function submitPending() {
  // Networking errors keep the exact signed request available for another attempt.
  if (!pending) return;
  const slot = pendingSlot(pending.tx);
  let result;
  try {
    result = await wallet.send(pending);
  } catch (error) {
    if ([400, 403, 404, 409].includes(error.status)) {
      remove(slot);
      pending = recoverPending();
      throw error;
    }
    throw new Error('Transfer result unknown. Retry the same transfer before making another. Reference ' + pending.tx);
  }
  receipt = { ...result, payer: pending.payer, payee: pending.payee, amount: pending.amount };
  remove(slot);
  pending = recoverPending();
  transfer.reset();
  if (bridge?.kind === 'transfer') value(transfer, 'payee').value = bridge.ref;
  announce('Sent ' + format(receipt.amount) + '. Receipt ' + receipt.tx);
  await refresh().catch(() => announce('Transfer confirmed. Refresh to update your balance.'));
}

click('send', async () => {
  if (!review || pending) return;
  pending = recoverPending();
  if (pending) {
    review = undefined;
    throw new Error('A transfer is already pending. Retry it before sending another.');
  }
  const candidate = await wallet.prepare(review.payee, review.amount);
  if (!save(pendingSlot(candidate.tx), wallet.protectPending(candidate))) {
    throw new Error('This browser cannot save the retry record. Open the wallet in a browser profile with local storage enabled.');
  }
  pending = candidate;
  review = undefined;
  await submitPending();
});
click('retry', submitPending);
click('cancel', () => { review = undefined; });
click('refresh', () => refresh());
click('more', () => refresh(true));
click('share', () => postToChaff(addressText()));
click('share-receipt', () => postToChaff(receiptText()));

async function copy(id, text) {
  const input = element(id);
  input.select();
  try {
    await navigator.clipboard.writeText(text);
    announce('Copied.');
  } catch {
    announce('The text is selected. Use your device’s copy command.');
  }
}
click('copy-address', () => copy('address', wallet.address));
click('copy-receipt', () => copy('receipt-value', receiptText()));
element('backup-panel').addEventListener('toggle', () => {
  element('backup-text').value = wallet && element('backup-panel').open ? JSON.stringify(vault) : '';
});
click('copy-backup', () => copy('backup-text', JSON.stringify(vault)));

click('backup', () => {
  const href = URL.createObjectURL(new Blob([JSON.stringify(vault)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = href;
  link.download = 'swift-' + wallet.address.slice(0, 12) + '.json';
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
});
click('lock', () => {
  wallet.lock();
  wallet = vault = pending = receipt = review = undefined;
  registered = false;
  element('activity').replaceChildren();
  element('balance').textContent = '— SCP';
  element('address').value = '';
  element('receipt-value').value = '';
  element('backup-panel').open = false;
  element('backup-text').value = '';
  element('receipt-check').textContent = '';
  element('receipt-check').hidden = true;
  transfer.reset();
  announce('Wallet locked.');
});
click('choose-file', () => {
  cached = null;
  announce('Choose an encrypted wallet file.');
});

if (bridge) {
  element('bridge').hidden = false;
  element('bridge').textContent = {
    address: 'Chaff requested your wallet address.',
    transfer: 'Chaff requested a transfer to ' + bridge.ref + '. Review the recipient and amount before confirming.',
    verify: 'Chaff requested verification of transfer ' + (bridge.kind === 'verify' ? bridge.ref : '') + '.',
  }[bridge.kind];
}
update();
