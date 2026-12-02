import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { existsSync } from 'node:fs';

const base = new URL('../pq-server/build/hardened/', import.meta.url);
const candidates = process.platform === 'win32'
  ? ['Release/swift-pq-server.exe', 'swift-pq-server.exe'] : ['swift-pq-server'];
const executable = process.env.SWIFT_PQ_SERVER || candidates.map((path) => fileURLToPath(new URL(path, base))).find(existsSync);
if (!executable) throw new Error('Build the C server first with CMake. See README.md.');
if (process.argv.length < 5) throw new Error('Usage: npm start -- DATABASE WITNESS TREASURY_PUBLIC_KEY [PORT]');
const child = spawn(executable, ['serve', ...process.argv.slice(2)], { stdio: 'inherit' });
child.on('error', (error) => { console.error(error.message); process.exitCode = 1; });
child.on('exit', (code) => { process.exitCode = code ?? 1; });
