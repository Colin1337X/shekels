import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';

const html = await readFile(new URL('../dist/swift-wallet.html', import.meta.url));
const port = Number(process.env.SWIFT_WALLET_PORT || 1001);
createServer((req, res) => {
  if (!['GET', 'HEAD'].includes(req.method) || !['/', '/swift-wallet.html'].includes(req.url)) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer' })
    .end(req.method === 'HEAD' ? undefined : html);
}).listen(port, '127.0.0.1', () => console.log(`SWIFT wallet preview on http://127.0.0.1:${port}`));
