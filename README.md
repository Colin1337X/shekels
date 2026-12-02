# SWIFT-PQ

SWIFT-PQ is a wallet and shielded ledger for SHKL. The main client is a self-contained HTML file. The Tauri client bundles the same interface and Rust/WASM wallet engine.

## Build

Use Node.js 24 or newer, Rust 1.98.1 or newer, CMake and a C toolchain. On Windows use a Visual Studio x64 Developer PowerShell with the Windows SDK and its WinSQLite library. On macOS and Linux install the SQLite development package. CMake fetches the pinned CivetWeb source.

```powershell
npm ci
rustup target add wasm32-unknown-unknown
cmake -S pq-server -B pq-server/build/hardened -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build pq-server/build/hardened
npm run build
```

On macOS or Linux, omit `-G "NMake Makefiles"`. Open `dist/swift-wallet.html` directly, or run `npm run preview` to serve it on a second loopback port. To bundle the wallet on a native platform, use [Tauri’s platform prerequisites](https://v2.tauri.app/start/prerequisites/).

For large ledgers, serve the wallet from HTTPS or a browser-trusted loopback origin with Origin Private File System (OPFS) support in a dedicated worker. Browsers and WebViews that restrict OPFS use the in-memory mode, which supports up to 32,768 ledger records. The network and treasury pin remain the same when switching wallet origins. Import the encrypted backup at the new origin and verify the ledger there.

| Platform | Commands |
| --- | --- |
| Windows | `npm run tauri -- build --bundles nsis` |
| macOS | `npm run tauri -- build --bundles dmg` |
| Android | `npm run tauri -- android init`, then `npm run tauri -- android build --apk` |
| iOS | `npm run tauri -- ios init`, then `npm run tauri -- ios build` on a Mac with Xcode and Apple signing configured |

## Run a SHKL network

The C server uses a ledger database, a local checkpoint mirror, and a separate checkpoint authority. The authority retains the latest head in its own SQLite database, independently of the ledger host’s backups and restores. Give it a separate host or administrative domain, storage, and ML-DSA-87 signing key. Keep the treasury signing seed offline. The tool creates new files and refuses to overwrite an existing key or packet.

```powershell
$tool = './pq-server/build/hardened/rust/release/swift-pq-tool.exe'
$server = './pq-server/build/hardened/swift-pq-server.exe'
$keys = Join-Path $env:LOCALAPPDATA 'SwiftPQ'
$data = Join-Path $keys 'data'
$guard = Join-Path $keys 'guard'
New-Item -ItemType Directory -Path $data,$guard -Force | Out-Null
& $tool treasury (Join-Path $keys 'treasury.seed') (Join-Path $keys 'treasury.pub')
```

On the authority host, use the built native binaries to provision a new network. The authority initializes at the empty commitment root and listens on loopback.

```powershell
$network = node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
& $tool treasury authority.seed authority.pub
node -e "require('node:fs').writeFileSync('authority.token', require('node:crypto').randomBytes(32), {flag:'wx',mode:0o600})"
& $server witness-init authority.db $network
& $server witness-serve authority.db authority.seed authority.token 1001
```

Protect the authority’s files with host-specific permissions. Keep `authority.seed` and `authority.db` on the authority host. Copy the pinned `authority.pub` and private writer token to the ledger operator through a trusted channel. Use an authenticated, encrypted tunnel to expose the authority’s loopback listener on the ledger host. The ledger authenticates its requests with the writer token. The authority signs a fresh, nonce-bound response for the ledger process to verify.

```powershell
$env:SWIFT_WITNESS_PORT = '1001'
$env:SWIFT_WITNESS_PUBLIC_KEY = Join-Path $keys 'authority.pub'
$env:SWIFT_WITNESS_WRITER_TOKEN = Join-Path $keys 'authority.token'
& $server init (Join-Path $data 'shielded.db') (Join-Path $guard 'witness.db') (Join-Path $keys 'treasury.pub')
npm start -- (Join-Path $data 'shielded.db') (Join-Path $guard 'witness.db') (Join-Path $keys 'treasury.pub') 1000
```

Create a wallet in the HTML client using the service origin and a trusted network pin. The pin format is `sw2pin:<network ID>:<SHA-256 of the raw treasury public key>`, with lowercase hexadecimal for both values. Obtain both values from the trusted operator. Save the encrypted wallet backup and password, then copy the receiving address.

```powershell
$address = 'paste-the-receiving-address'
& $tool mint (Join-Path $keys 'treasury.seed') $address 100 mint.packet
curl.exe -H "Content-Type: application/octet-stream" --data-binary "@mint.packet" http://127.0.0.1:1000/v2/transactions
```

Sync the wallet and send to another SHKL receiving address. If note fragmentation prevents a payment, **Combine notes** merges two notes in the same wallet. The encrypted retry record lets the wallet resubmit the exact packet after an interrupted request.

For LAN use, terminate HTTPS at a reverse proxy with a certificate trusted by client devices. The C server binds to loopback. Serve the wallet HTML from a trusted origin independent of the API operator. Configure request-body and request-rate limits at the proxy. Keep the treasury seed offline, and share the intended API origin and treasury key with wallet users through a trusted channel.

Keep ledger and mirror directories writable only by the service operator. Use local storage with SQLite rollback journaling for atomic commits. Startup validates ledger history and checks the independently retained head before serving. The ledger saves a pending packet before asking the authority to advance. If acknowledgement is interrupted, retrying the packet or restarting the service reconciles the saved packet against the authority. If the ledger host loses both local files, recovery needs a ledger history that reaches the authority’s current checkpoint. Keep the authority’s durable state out of the ledger restore workflow. The authority sees checkpoint metadata, including the number of commitments, and receives no transfer packets.

For a disposable loopback fixture, run `npm run seed:local -- 18477` after building the C server and wallet. It starts a server with nine synthetic records and prints its origin, process ID, database location and trusted network pin. This uses `init-local` and `serve-local`. Both checkpoint copies share the local restore domain. The fixture keeps its synthetic labels and amounts in a local JSON file alongside the database.

## Migrate a witness-less ledger

This import supports the original witness-less C schema (`PRAGMA user_version=0`), with up to 65,536 commitments. Stop all writers and use a checkpointed SQLite source with no WAL, SHM or journal sidecar. Preserve an independently retained copy or authenticated manifest digest for the exact accepted transaction history. Inspection verifies the packet history and derives a candidate manifest. The offline treasury operator signs it only after confirming its SHA-256 through that independent source. Approval establishes which history the new witness accepts as its starting point.

```powershell
node scripts/migrate-pq.mjs inspect original.db treasury.pub candidate.manifest
& $tool approve-migration treasury.seed candidate.manifest $trustedManifestSha256 approved.migration
node scripts/migrate-pq.mjs import original.db shielded.db witness.db treasury.pub approved.migration
```

The import preserves the network ID, treasury key, packet bytes, and packet order. It leaves the source in place. Start with fresh destination paths. An interrupted import can be retried against the same output paths until activation, provided every existing output matches the approval. Keep the wallet and API at the same trusted origins to preserve saved settings. Provision a new independent authority from the approved manifest's network ID, sequence, number of leaves, root, and history using `witness-init WITNESS_DB NETWORK_ID_HEX SEQ LEAVES ROOT_HEX HISTORY_HEX`. For an empty source, provide only the database path and network ID. Keep that one-time provisioning decision in the independent domain. With an existing authority, preserve its database and verify that the migrated ledger reaches the retained head.

Configure the `SWIFT_WITNESS_*` settings for that authority, run `swift-pq-server activate shielded.db witness.db treasury.pub`, then use strict `serve`. The same activation command upgrades an existing local ledger and witness pair after its head has been independently authenticated and provisioned on the authority. Keep authority state outside normal ledger backups and restores.

## Chaff

Build the wallet with `SWIFT_CHAFF_ORIGIN` set to the exact Chaff HTTPS origin. Host the generated HTML on a separate trusted HTTPS origin and set `CHAFF_SWIFT_WALLET_URL` to that page when building Chaff. Preserve any existing Chaff admission-pin configuration. Both origins need an opener relationship for the popup handoff. A `Cross-Origin-Opener-Policy: same-origin` response breaks that handoff.

Users share a SHKL address in a verified conversation, open the wallet to authorize the transfer, then review and share the returned receipt. Chaff sends the address and receipt as ordinary signed, end-to-end encrypted messages. A receipt includes a random tag opened by both participating wallets. The recipient verifies the tag and amount against a locally owned note in the verified ledger.

## Protocol

- Two fixed input slots and two fixed output slots. A private input can use a zero-value dummy to conceal whether one or two notes were spent. One output pays the recipient and the other carries change, including zero change.
- The STARK proves knowledge of the spending secrets, valid Merkle membership for active inputs, correctly derived nullifiers and output commitments, 32-bit amount ranges, positive payment, and value conservation. Its public statement binds the network, anchor, commitments, nullifiers, and ciphertext bytes. It uses Poseidon2 over Goldilocks, a degree-five extension for challenges, and Plonky3’s hiding FRI and salted Merkle commitments. [Plonky3 architecture](https://github.com/Plonky3/Plonky3/blob/main/docs/architecture.md)
- The two fixed-length note envelopes use ML-KEM-1024, HKDF-SHA-512, and AES-256-GCM-SIV. Receiving addresses are exchanged outside the API. Each note has a randomized ownership commitment. Wallets download the same public pages, verify proofs and mint signatures, reconstruct the commitment tree, and trial-decrypt the notes locally. The password-derived Argon2id vault key protects the wallet seed with AES-256-GCM-SIV.
- The C service calls Rust to verify mint signatures and spend proofs. The ledger commits an admissible packet and its local checkpoint mirror after the independent authority has durably acknowledged the next checkpoint. The database stores no account, address, or transfer amount field.

| Endpoint | Wire |
| --- | --- |
| `GET /v2/network` | JSON with protocol version, currency, network ID and treasury public key. |
| `GET /v2/ledger?after=N` | Little-endian tip and record count, 48-byte tip root, 32-byte transaction history digest, then up to four length-prefixed transaction packets. |
| `GET /v2/checkpoint` | JSON containing the witnessed sequence, commitment root and history digest. |
| `POST /v2/transactions` | Uncompressed `application/octet-stream` packet. Returns transaction reference and sequence. |

The commitment tree grows through depths 16, 20, 24, and 28. Each stage activates on the first append beyond the preceding capacity. The depths above 20 activate after 1,048,576 and 16,777,216 commitments respectively. Promotion preserves prior commitments, anchors, and nullifiers. The protocol ceiling is 268,435,456 commitments, and the ledger retains the full transaction history.

On OPFS-capable browsers, the wallet keeps its tree and indexes in encrypted local pages and verifies one packet at a time. The encrypted index root is recorded with the verified checkpoint after the pages are durably written. Reopening and retrying an interrupted sync resume from the last accepted checkpoint. The wallet rebuilds from public ledger pages on the first sync and when upgrading from the old cache format. The index reuses freed page slots, and its append-only free-page journal grows with committed updates. Browser disk capacity and quota govern how much history can be retained locally. Open a given wallet in one tab at a time while its page files are in use.

The operator can see timing, traffic and ledger shape, and the treasury sees the amounts it issues. A wallet checks the transaction history digest and note root against its retained checkpoint. A fresh profile still needs an independently trusted checkpoint to rule out cross-device equivocation. The proof binds the envelope bytes. The recipient confirms delivery by decrypting and verifying the committed note. A Chaff receipt identifies a verified wallet entry and amount, with payment attribution supplied by the conversation context. The application proof and post-quantum security claims still need independent review.

The earlier transparent ledger remains in its original database and uses a separate client and `/v1` API. Use `npm run start:legacy` and `npm run build:legacy` if needed. Version 1 backups, keys and balances remain on that ledger.

## Verify

Run `npm run test:pq` for the proof and wallet tests, `npm run test:client` for stream framing and storage adapter tests, and `ctest --test-dir pq-server/build/hardened --output-on-failure` for the C commitment-tree boundaries. After building C and WASM, run `npm run test:server`, `npm run test:witness`, `npm run test:independent`, and `npm run test:migration`. The Chaff browser suite accepts `CHAFF_TEST_SWIFT_ROOT` pointing at this workspace to exercise the complete shielded transfer flow with an independent checkpoint authority.

For the depth-20 browser test, configure CMake with `-DSWIFT_BUILD_BOUNDARY_FIXTURE=ON` and build `swift-pq-boundary-fixture`. Run `npm run test:boundary`, then run the Chaff suite with `CHAFF_TEST_SWIFT_ROLLOVER=1` and `CHAFF_TEST_SWIFT_ROOT` pointing here. The test-only server and wallet start from a compact synthetic prefix at 1,048,575 commitments, then exercise genuine mint, spend and receipt verification across the boundary. The dedicated fixture build keeps the synthetic prefix out of the normal server and wallet.

---
support me:

XMR: `84tKeiZnQmR5wyrL7DDnbTNmZcCQTDmrnjVjc9agtBeTAmHedC7B7beh3JtQb7vT1qbWtqjspUZfSc3LUDeXHShe4hSuddT`
