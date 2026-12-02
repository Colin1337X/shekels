import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { link, lstat, mkdtemp, open, realpath, rm, writeFile } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const suffix = process.platform === 'win32' ? '.exe' : '';
const executable = process.env.SWIFT_PQ_SERVER || fileURLToPath(new URL('../pq-server/build/hardened/swift-pq-server' + suffix, import.meta.url));
const manifestSize = 2752;
const treasurySize = 2592;
const approvalSize = manifestSize + 4627;

function native(args) {
  return new Promise((done, fail) => {
    const child = spawn(executable, args, { stdio: 'inherit', windowsHide: true });
    child.once('error', fail);
    child.once('exit', (status) => status === 0 ? done() : fail(new Error('Native migration command did not validate the inputs.')));
  });
}

async function canonical(value) {
  const target = resolve(value);
  return join(await realpath(dirname(target)), basename(target));
}

async function regular(path, optional = false) {
  let info;
  try { info = await lstat(path, { bigint: true }); }
  catch (error) { if (optional && error.code === 'ENOENT') return undefined; throw error; }
  if (!info.isFile() || info.isSymbolicLink()) throw new Error('Expected an ordinary file at ' + path);
  return info;
}

async function readExact(path, size) {
  const info = await regular(path);
  if (info.size !== BigInt(size)) throw new Error('Input has an unexpected size.');
  const file = await open(path, 'r');
  try {
    const buffer = Buffer.alloc(size + 1);
    let sizeRead = 0;
    while (sizeRead < buffer.length) {
      const { bytesRead } = await file.read(buffer, sizeRead);
      if (bytesRead === 0) break;
      sizeRead += bytesRead;
    }
    if (sizeRead !== size) throw new Error('Input changed while being read.');
    return buffer.subarray(0, size);
  } finally { await file.close(); }
}

function pathKey(path) { return process.platform === 'win32' ? path.toLowerCase() : path; }
function different(paths) {
  if (new Set(paths.map(pathKey)).size !== paths.length) throw new Error('Source, approval, treasury and output paths must be distinct.');
}

function sameFile(left, right) { return left && right && left.dev === right.dev && left.ino === right.ino; }

function manifestInfo(bytes) {
  const hex = (start, length) => bytes.subarray(start, start + length).toString('hex');
  const sha256 = (value) => createHash('sha256').update(value).digest('hex');
  return {
    candidateSha256: sha256(bytes), network: hex(8, 32), treasurySha256: sha256(bytes.subarray(40, 2632)),
    seq: bytes.readUInt32LE(2632), leaves: bytes.readUInt32LE(2636), root: hex(2640, 48),
    history: hex(2688, 32), packetHistory: hex(2720, 32),
  };
}

async function stageDirectory(target, stages) {
  const parent = dirname(target);
  const dir = await mkdtemp(join(parent, '.swift-migration-'));
  stages.push({ dir, parent });
  return dir;
}

async function removeStage({ dir, parent }) {
  const actual = await realpath(dir);
  if (pathKey(actual) !== pathKey(dir) || pathKey(dirname(actual)) !== pathKey(parent) ||
      !basename(actual).startsWith('.swift-migration-')) throw new Error('Migration staging cleanup path changed.');
  await rm(actual, { recursive: true, force: true, maxRetries: 3 });
}

async function publish(staged, final) {
  if (await regular(final, true)) return;
  try { await link(staged, final); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
}

async function inspect(args) {
  const [source, key, manifest] = await Promise.all(args.map(canonical));
  different([source, key, manifest]);
  await regular(source);
  await regular(key);
  if (await regular(manifest, true)) throw new Error('The manifest output already exists.');
  await native(['migration-inspect', source, key, manifest]);
  console.log(JSON.stringify({ manifest, ...manifestInfo(await readExact(manifest, manifestSize)) }, null, 2));
}

async function importLedger(args) {
  const [source, database, witness, key, approval] = await Promise.all(args.map(canonical));
  different([source, database, witness, key, approval]);
  const sourceInfo = await regular(source);
  const stages = [];
  try {
    const stage = await stageDirectory(database, stages);
    const frozenKey = join(stage, 'treasury.pub');
    const frozenApproval = join(stage, 'migration.approval');
    const witnessStage = join(await stageDirectory(witness, stages), 'witness.db');
    const databaseStage = join(stage, 'ledger.db');
    const [keyBytes, approvalBytes] = await Promise.all([readExact(key, treasurySize), readExact(approval, approvalSize)]);
    await Promise.all([
      writeFile(frozenKey, keyBytes, { flag: 'wx', mode: 0o600 }),
      writeFile(frozenApproval, approvalBytes, { flag: 'wx', mode: 0o600 }),
    ]);

    const outputs = async () => {
      const files = await Promise.all([regular(database, true), regular(witness, true)]);
      if (files.some((file) => sameFile(file, sourceInfo)) || sameFile(files[0], files[1])) {
        throw new Error('Destination files alias the source or one another.');
      }
      return files;
    };
    const options = [frozenKey, frozenApproval];
    const existing = await outputs();
    if (existing.every(Boolean)) {
      const candidate = join(stage, 'source.manifest');
      await native(['migration-inspect', source, frozenKey, candidate]);
      if (!(await readExact(candidate, manifestSize)).equals(approvalBytes.subarray(0, manifestSize))) {
        throw new Error('The source no longer matches the offline migration approval.');
      }
      await native(['migration-validate', database, witness, ...options]);
      console.log('Existing ledger and witness match the approved migration checkpoint.');
      return;
    }

    await native(['migration-stage', source, databaseStage, witnessStage, ...options]);
    const current = await outputs();
    // A complete validated pair is required before publishing either missing file.
    await native(['migration-validate', current[0] ? database : databaseStage, current[1] ? witness : witnessStage, ...options]);
    await publish(databaseStage, database);
    await publish(witnessStage, witness);
    await outputs();
    await native(['migration-validate', database, witness, ...options]);
    console.log(JSON.stringify({ database, witness, ...manifestInfo(approvalBytes.subarray(0, manifestSize)) }, null, 2));
  } finally {
    await Promise.all(stages.map(removeStage));
  }
}

const [command, ...args] = process.argv.slice(2);
try {
  if (command === 'inspect' && args.length === 3) await inspect(args);
  else if (command === 'import' && args.length === 5) await importLedger(args);
  else throw new Error('Usage: inspect SOURCE TREASURY_PUBLIC_KEY MANIFEST | import SOURCE DEST_LEDGER DEST_WITNESS TREASURY_PUBLIC_KEY APPROVAL');
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
