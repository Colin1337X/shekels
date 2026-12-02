import { openLedger } from '../server/ledger.js';

const [address, amount, reference, ...extra] = process.argv.slice(2);
if (!address || !/^\d+$/.test(amount ?? '') || !reference || extra.length) {
  console.error('Usage: npm run issue -- <wallet address> <whole SCP> <unique 64-character lowercase hex reference>');
  process.exitCode = 1;
} else {
  const ledger = openLedger(process.env.SWIFT_DB || 'transactions.db');
  try {
    console.log(JSON.stringify(ledger.issue(address, Number(amount), reference)));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  } finally {
    ledger.close();
  }
}
