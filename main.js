import { resolve } from 'node:path';
import express from 'express';
import { openLedger, LedgerError } from './server/ledger.js';

export function createService({ database = 'transactions.db' } = {}) {
  const ledger = openLedger(database);
  const app = express();
  app.disable('x-powered-by');
  app.use('/v1', (req, res, next) => {
    res.set({
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'",
    });
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
  });
  const json = express.json({ limit: '32kb', inflate: false });
  const post = (path, operation) => app.post('/v1/' + path, json, (req, res) => {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      throw new LedgerError(400, 'A JSON object is required.');
    }
    res.json(operation(req.body));
  });
  app.get('/v1/network', (_req, res) => res.json({ protocol: 1, currency: 'SCP', network: ledger.network }));
  app.get('/v1/wallets/:address', (req, res) => res.json(ledger.keys(req.params.address)));
  app.get('/v1/ledger', (req, res) => {
    const after = req.query.after ?? '0';
    if (typeof after !== 'string' || !/^\d{1,16}$/.test(after)) throw new LedgerError(400, 'Invalid ledger cursor.');
    res.json(ledger.publicPage(Number(after)));
  });
  post('wallets', ledger.register);
  post('account', ledger.account);
  post('transfers', ledger.transfer);
  app.use((_req, res) => res.status(404).json({ error: 'Unknown SWIFT route.' }));
  app.use((error, _req, res, _next) => {
    const status = error instanceof LedgerError ? error.status : error.status === 413 ? 413 :
      error.status === 415 ? 415 : error.status === 400 ? 400 : 500;
    if (status === 500) console.error(error);
    res.status(status).json({ error: error instanceof LedgerError ? error.message :
      { 400: 'Invalid JSON request.', 413: 'Request too large.', 415: 'Unsupported request encoding.', 500: 'Transfer service error.' }[status] });
  });
  return { app, close: ledger.close };
}

if (process.argv[1] && import.meta.filename === resolve(process.argv[1])) {
  const port = Number(process.env.SWIFT_PORT || 1000);
  const host = process.env.SWIFT_HOST || '127.0.0.1';
  const { app, close } = createService({ database: process.env.SWIFT_DB });
  const server = app.listen(port, host, () => console.log(`SWIFT SCP API listening on ${host}:${port}`));
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => server.close(close));
}
