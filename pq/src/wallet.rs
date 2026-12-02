use std::collections::{HashMap, HashSet};

use aes_gcm_siv::{
    Aes256GcmSiv, Nonce,
    aead::{Aead, AeadInPlace, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use ml_kem::DecapsulationKey1024;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::note::{self, Digest, EMPTY, F, MAX_AMOUNT, Tree, TreeCheckpoint};
use crate::proof::{self, Input, Output};
use crate::wire::{self, Address, Id, Note, Tx};
use crate::{Result, entropy};

const SNAPSHOT_LIMIT: usize = 16 * 1024 * 1024;

#[cfg(any(test, target_arch = "wasm32"))]
mod paging;

pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn decode(text: &str, limit: usize) -> Result<Vec<u8>> {
    if text.len() > (limit * 4).div_ceil(3) {
        return Err("Encoded data exceeds the size limit.");
    }
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| "Invalid data encoding.")
}
fn hex_array<const N: usize>(text: &str) -> Result<[u8; N]> {
    let mut value = [0; N];
    hex::decode_to_slice(text, &mut value).map_err(|_| "Invalid network configuration.")?;
    Ok(value)
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    pub version: u8,
    pub origin: String,
    pub network: String,
    pub treasury: String,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl Vault {
    fn context(&self) -> Vec<u8> {
        [
            b"SWIFT-PQ/SHKL/vault/v2".as_slice(),
            self.origin.as_bytes(),
            self.network.as_bytes(),
            self.treasury.as_bytes(),
        ]
        .concat()
    }
}

fn vault_cipher(password: &str, salt: [u8; 16]) -> Result<Aes256GcmSiv> {
    if password.len() > 4096 {
        return Err("Wallet password is too long.");
    }
    let mut key = Zeroizing::new([0; 32]);
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| "Cannot configure wallet KDF.")?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, key.as_mut())
        .map_err(|_| "Wallet key derivation failed.")?;
    Aes256GcmSiv::new_from_slice(key.as_ref()).map_err(|_| "Invalid wallet key.")
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ActivityKind {
    Issued,
    Sent,
    Received,
    Combined,
}

#[derive(Clone, Serialize, Deserialize)]
struct Activity {
    tx: String,
    amount: u64,
    kind: ActivityKind,
    seq: usize,
    receipt: Option<Receipt>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Receipt {
    tag: Id,
    amount: u64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Owned {
    note: Note,
    position: usize,
}

#[derive(Serialize, Deserialize)]
struct ScanState {
    tree: Tree,
    roots: Vec<Digest>,
    history: Vec<Id>,
    transactions: HashMap<Id, usize>,
    anchors: HashSet<Digest>,
    commitments: HashSet<Digest>,
    nullifiers: HashSet<Digest>,
    owned: HashMap<Digest, Owned>,
    activity: Vec<Activity>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub struct Checkpoint {
    pub seq: usize,
    pub root: String,
    pub history: String,
}

impl ScanState {
    fn checkpoint(&self, seq: usize) -> Option<Checkpoint> {
        Some(Checkpoint {
            seq,
            root: hex::encode(note::encode(*self.roots.get(seq)?)),
            history: hex::encode(self.history.get(seq)?),
        })
    }
}

impl Default for ScanState {
    fn default() -> Self {
        let tree = Tree::default();
        let roots = vec![tree.root()];
        Self {
            tree,
            roots,
            history: vec![[0; 32]],
            transactions: HashMap::new(),
            anchors: HashSet::new(),
            commitments: HashSet::new(),
            nullifiers: HashSet::new(),
            owned: HashMap::new(),
            activity: Vec::new(),
        }
    }
}

struct ScanUndo {
    tree: TreeCheckpoint,
    seq: usize,
    activity_len: usize,
    nullifiers: Vec<Digest>,
    owned: HashMap<Digest, Option<Owned>>,
    retained_anchors: HashSet<Digest>,
}

enum ScanRollback {
    Empty,
    Incremental(Box<ScanUndo>),
}

pub struct Wallet {
    secret: Digest,
    view: DecapsulationKey1024,
    pending_key: [u8; 32],
    snapshot_key: [u8; 32],
    pub address: Address,
    treasury: [u8; wire::TREASURY_LEN],
    state: ScanState,
    before_scan: Option<ScanRollback>,
    #[cfg(any(test, target_arch = "wasm32"))]
    paged: Option<paging::Ledger>,
}

impl Drop for Wallet {
    fn drop(&mut self) {
        self.secret.fill(F::new(0));
        self.pending_key.zeroize();
        self.snapshot_key.zeroize();
    }
}

impl Wallet {
    fn from_seed(seed: &[u8], network: Id, treasury: [u8; wire::TREASURY_LEN]) -> Result<Self> {
        let hkdf = Hkdf::<Sha512>::new(Some(&network), seed);
        fn expand<const N: usize>(hkdf: &Hkdf<Sha512>, info: &[u8]) -> Result<Zeroizing<[u8; N]>> {
            let mut result = Zeroizing::new([0; N]);
            hkdf.expand(info, result.as_mut())
                .map_err(|_| "Wallet key derivation failed.")?;
            Ok(result)
        }
        let secret = note::from_entropy(*expand(&hkdf, b"SWIFT-PQ/SHKL/ownership/v2")?);
        let view = DecapsulationKey1024::from_seed(ml_kem::Seed::from(*expand(
            &hkdf,
            b"SWIFT-PQ/SHKL/view/v2",
        )?));
        let pending_key = *expand(&hkdf, b"SWIFT-PQ/SHKL/outbox/v2")?;
        let snapshot_key = *expand(&hkdf, b"SWIFT-PQ/SHKL/snapshot/v2")?;
        let address = Address {
            network,
            owner: note::owner(secret),
            kem: view.encapsulation_key().clone(),
        };
        Ok(Self {
            secret,
            view,
            pending_key,
            snapshot_key,
            address,
            treasury,
            state: ScanState::default(),
            before_scan: None,
            #[cfg(any(test, target_arch = "wasm32"))]
            paged: None,
        })
    }

    pub fn create(
        origin: String,
        network: String,
        treasury: String,
        password: &str,
        pin: &str,
    ) -> Result<(Vault, Self)> {
        let network_id = hex_array(&network)?;
        let treasury_key: [u8; wire::TREASURY_LEN] = hex_array(&treasury)?;
        let expected = format!(
            "sw2pin:{}:{}",
            hex::encode(network_id),
            hex::encode(Sha256::digest(treasury_key))
        );
        if pin != expected {
            return Err("The transfer server does not match the trusted network and treasury key.");
        }
        if password.chars().count() < 12 {
            return Err("Use a password with at least 12 characters.");
        }
        let seed = Zeroizing::new(entropy::<64>()?);
        let salt = entropy::<16>()?;
        let nonce = entropy::<12>()?;
        let mut vault = Vault {
            version: 2,
            origin,
            network,
            treasury,
            salt: hex::encode(salt),
            nonce: hex::encode(nonce),
            ciphertext: String::new(),
        };
        let wallet = Self::from_seed(seed.as_ref(), network_id, treasury_key)?;
        let cipher = vault_cipher(password, salt)?;
        let encrypted = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: seed.as_ref(),
                    aad: &vault.context(),
                },
            )
            .map_err(|_| "Wallet encryption failed.")?;
        vault.ciphertext = encode(encrypted);
        Ok((vault, wallet))
    }

    pub fn unlock(vault: &Vault, password: &str) -> Result<Self> {
        if vault.version != 2 {
            return Err("This backup is not a SWIFT-PQ wallet.");
        }
        let network = hex_array(&vault.network)?;
        let treasury = hex_array(&vault.treasury)?;
        let encrypted = decode(&vault.ciphertext, 80)?;
        if encrypted.len() != 80 {
            return Err("Invalid encrypted backup.");
        }
        let cipher = vault_cipher(password, hex_array(&vault.salt)?)?;
        let seed = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(hex_array::<12>(&vault.nonce)?),
                    Payload {
                        msg: &encrypted,
                        aad: &vault.context(),
                    },
                )
                .map_err(|_| "Check the wallet password and backup.")?,
        );
        Self::from_seed(&seed, network, treasury)
    }

    pub fn seq(&self) -> usize {
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &self.paged {
            return paged.seq();
        }
        self.state.roots.len() - 1
    }
    pub fn root_at(&self, seq: usize) -> Option<String> {
        #[cfg(any(test, target_arch = "wasm32"))]
        if self.paged.is_some() {
            return self.checkpoint(seq).map(|p| p.root);
        }
        self.state
            .roots
            .get(seq)
            .map(|root| hex::encode(note::encode(*root)))
    }

    pub fn checkpoint(&self, seq: usize) -> Option<Checkpoint> {
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &self.paged {
            return paged.checkpoint(seq).ok().flatten();
        }
        self.state.checkpoint(seq)
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn checkpoint_checked(&self, seq: usize) -> Result<Option<Checkpoint>> {
        if let Some(paged) = &self.paged {
            return paged.checkpoint(seq);
        }
        Ok(self.state.checkpoint(seq))
    }

    pub fn begin_scan(&mut self) -> Result<()> {
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &mut self.paged {
            return paged.begin();
        }
        if self.before_scan.is_some() {
            return Err("A ledger scan is already in progress.");
        }
        self.before_scan = Some(if self.seq() == 0 {
            ScanRollback::Empty
        } else {
            ScanRollback::Incremental(Box::new(ScanUndo {
                tree: self.state.tree.checkpoint(),
                seq: self.seq(),
                activity_len: self.state.activity.len(),
                nullifiers: Vec::new(),
                owned: HashMap::new(),
                retained_anchors: HashSet::new(),
            }))
        });
        Ok(())
    }

    pub fn finish_scan(&mut self, commit: bool) -> Result<()> {
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &mut self.paged {
            return paged.finish(commit);
        }
        let before = self
            .before_scan
            .take()
            .ok_or("No ledger scan is in progress.")?;
        if commit {
            return Ok(());
        }
        match before {
            ScanRollback::Empty => self.state = ScanState::default(),
            ScanRollback::Incremental(undo) => {
                let state = &mut self.state;
                for commitment in state.tree.appended_since(&undo.tree) {
                    state.commitments.remove(commitment);
                }
                state.tree.rollback(undo.tree);
                if state.roots.len() > undo.seq + 1 {
                    state.transactions.retain(|_, seq| *seq <= undo.seq);
                }
                for root in state.roots.drain(undo.seq + 1..) {
                    if !undo.retained_anchors.contains(&root) {
                        state.anchors.remove(&root);
                    }
                }
                state.history.truncate(undo.seq + 1);
                state.activity.truncate(undo.activity_len);
                for nullifier in undo.nullifiers {
                    state.nullifiers.remove(&nullifier);
                }
                for (nullifier, original) in undo.owned {
                    if let Some(owned) = original {
                        state.owned.insert(nullifier, owned);
                    } else {
                        state.owned.remove(&nullifier);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn address_text(&self) -> String {
        self.address.encode()
    }
    pub fn balance(&self) -> u64 {
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &self.paged {
            return paged.balance();
        }
        self.state
            .owned
            .values()
            .map(|owned| u64::from(owned.note.amount))
            .sum()
    }

    pub fn scan(&mut self, packet: &[u8]) -> Result<()> {
        let tx = Tx::parse_versioned(packet)?;
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &mut self.paged {
            return paged.scan(tx, &self.address, &self.view, self.secret, &self.treasury);
        }
        if tx
            .spend_version()
            .is_some_and(|version| self.state.tree.len() < version.minimum_leaves())
        {
            return Err("Expanded-tree spends are unavailable until ledger promotion.");
        }
        tx.verify(self.address.network, &self.treasury)?;
        let id = tx.id(self.address.network);
        if self.state.transactions.contains_key(&id) {
            return Err("Ledger repeats a transaction.");
        }
        let spend = tx.is_spend();
        let count = if spend { 2 } else { 1 };
        if tx.outputs[..count]
            .iter()
            .any(|out| self.state.commitments.contains(out))
        {
            return Err("Ledger repeats a note commitment or exceeds tree capacity.");
        }
        if spend
            && (!self.state.anchors.contains(&tx.root)
                || tx
                    .nullifiers
                    .iter()
                    .any(|n| self.state.nullifiers.contains(n)))
        {
            return Err("Ledger contains an unknown anchor or a double spend.");
        }
        if self.state.tree.len() + count > note::MAX_CAPACITY {
            return Err("Ledger exceeds tree capacity.");
        }

        let openings: [Option<Note>; 2] = std::array::from_fn(|i| {
            if i >= count {
                None
            } else {
                wire::open(&self.address, &self.view, tx.nonce, i as u8, tx.output(i))
            }
        });
        let spent = if spend {
            tx.nullifiers
                .iter()
                .filter_map(|n| self.state.owned.get(n))
                .map(|o| u64::from(o.note.amount))
                .sum()
        } else {
            0
        };
        let mut undo = match &mut self.before_scan {
            Some(ScanRollback::Incremental(undo)) => Some(undo.as_mut()),
            _ => None,
        };
        if spend {
            for nullifier in tx.nullifiers {
                self.state.nullifiers.insert(nullifier);
                let removed = self.state.owned.remove(&nullifier);
                if let Some(undo) = undo.as_deref_mut() {
                    undo.nullifiers.push(nullifier);
                    if let Some(removed) = removed {
                        undo.owned.entry(nullifier).or_insert(Some(removed));
                    }
                }
            }
        }
        let seq = self.state.roots.len();
        for (i, opening) in openings.into_iter().take(count).enumerate() {
            let commitment = tx.outputs[i];
            if self.state.tree.len() == self.state.tree.capacity() {
                self.state.tree.expand()?;
            }
            let position = self.state.tree.append(commitment)?;
            self.state.commitments.insert(commitment);
            if let Some(note) = opening.filter(|note| note.amount > 0) {
                let nullifier = note::nullifier(self.secret, commitment);
                if !self.state.nullifiers.contains(&nullifier) {
                    let replaced = self.state.owned.insert(nullifier, Owned { note, position });
                    if let Some(undo) = undo.as_deref_mut() {
                        undo.owned.entry(nullifier).or_insert(replaced);
                    }
                }
            }
        }
        let root = self.state.tree.root();
        let history = wire::history_step(
            self.state.history[seq - 1],
            self.address.network,
            seq as u32,
            id,
            note::encode(root),
        );
        if !self.state.anchors.insert(root) {
            if let Some(undo) = undo {
                if self.state.roots[1..=undo.seq].contains(&root) {
                    undo.retained_anchors.insert(root);
                }
            }
        }
        self.state.roots.push(root);
        self.state.history.push(history);
        self.state.transactions.insert(id, seq);

        if let Some(row) = scan_activity(id, seq, spend, spent, openings) {
            self.state.activity.push(row);
        }
        Ok(())
    }

    fn sorted(&self) -> Vec<&Owned> {
        let mut notes: Vec<_> = self.state.owned.values().collect();
        notes.sort_unstable_by_key(|o| (o.note.amount, o.position));
        notes
    }

    fn select(notes: &[&Owned], amount: u32) -> Result<[Option<usize>; 2]> {
        if let Some(note) = notes.iter().find(|o| o.note.amount >= amount) {
            return Ok([Some(note.position), None]);
        }
        if notes.len() >= 2 {
            let (mut low, high) = (0, notes.len() - 1);
            while low < high {
                let sum = u64::from(notes[low].note.amount) + u64::from(notes[high].note.amount);
                if sum >= u64::from(amount) {
                    return Ok([Some(notes[low].position), Some(notes[high].position)]);
                }
                low += 1;
            }
        }
        Err("No two available notes cover this payment. Combine notes and try again.")
    }

    pub fn prepare(&self, to: &Address, amount: u32) -> Result<Pending> {
        self.require_committed_scan()?;
        if to.network != self.address.network {
            return Err("Recipient is on a different SWIFT network.");
        }
        if !(1..=MAX_AMOUNT).contains(&amount) {
            return Err("Enter a valid whole SHKL amount.");
        }
        if self.address.owner == to.owner {
            return Err("Use Combine notes to consolidate your own wallet.");
        }
        if self.balance() < u64::from(amount) {
            return Err("Insufficient SHKL.");
        }
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &self.paged {
            return self.spend(to, amount, paged.select(amount)?, false);
        }
        let notes = self.sorted();
        self.spend(to, amount, Self::select(&notes, amount)?, false)
    }

    pub fn combine(&self) -> Result<Pending> {
        self.require_committed_scan()?;
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &self.paged {
            let (amount, positions) = paged.combine()?;
            return self.spend(&self.address, amount, positions, true);
        }
        let notes = self.sorted();
        if notes.len() < 2 {
            return Err("At least two notes are needed to combine.");
        }
        let amount = notes[0]
            .note
            .amount
            .checked_add(notes[1].note.amount)
            .ok_or("These notes are too large to combine.")?;
        self.spend(
            &self.address,
            amount,
            [Some(notes[0].position), Some(notes[1].position)],
            true,
        )
    }

    fn spend(
        &self,
        to: &Address,
        amount: u32,
        positions: [Option<usize>; 2],
        combined: bool,
    ) -> Result<Pending> {
        let mut inputs = [Input {
            secret: EMPTY,
            rho: EMPTY,
            amount: 0,
            path: None,
        }; 2];
        let mut nullifiers = [EMPTY; 2];
        let mut total = 0u64;
        for (i, position) in positions.into_iter().enumerate() {
            if let Some(position) = position {
                let (nf, owned, path) = self.input_at(position)?;
                inputs[i] = Input {
                    secret: self.secret,
                    rho: owned.note.rho,
                    amount: owned.note.amount,
                    path: Some(path),
                };
                nullifiers[i] = nf;
                total += u64::from(owned.note.amount);
            } else {
                let secret = note::from_entropy(entropy()?);
                let rho = note::from_entropy(entropy()?);
                inputs[i] = Input {
                    secret,
                    rho,
                    amount: 0,
                    path: None,
                };
                nullifiers[i] =
                    note::nullifier(secret, note::commitment(note::owner(secret), rho, 0));
            }
        }
        let change = total
            .checked_sub(u64::from(amount))
            .and_then(|n| u32::try_from(n).ok())
            .ok_or("Change exceeds the supported note amount.")?;
        let nonce = entropy()?;
        let receipt = entropy()?;
        let outputs = [
            Output {
                owner: to.owner,
                rho: note::from_entropy(entropy()?),
                amount,
            },
            Output {
                owner: self.address.owner,
                rho: note::from_entropy(entropy()?),
                amount: change,
            },
        ];
        let (root, depth) = self.root_and_depth();
        let version =
            proof::Version::from_depth(depth).ok_or("Unsupported wallet commitment tree depth.")?;
        let mut bytes = vec![wire::spend_kind(version)];
        bytes.extend(nonce);
        bytes.extend(note::encode(root));
        for n in nullifiers {
            bytes.extend(note::encode(n));
        }
        for (slot, target) in [to, &self.address].into_iter().enumerate() {
            let out = Note {
                rho: outputs[slot].rho,
                amount: outputs[slot].amount,
                receipt,
            };
            bytes.extend(wire::seal(target, nonce, slot as u8, out)?);
        }
        let statement = wire::statement(
            self.address.network,
            &bytes,
            root,
            nullifiers,
            outputs.map(Output::commitment),
        );
        bytes.extend(proof::prove_version(version, &statement, inputs, outputs)?);
        let tx = hex::encode(Tx::parse_versioned(&bytes)?.id(self.address.network));
        Ok(Pending {
            tx,
            packet: encode(bytes),
            receipt: hex::encode(receipt),
            address: to.encode(),
            amount,
            combined,
        })
    }

    fn input_at(&self, position: usize) -> Result<(Digest, Owned, note::Path)> {
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &self.paged {
            return paged.input_at(position);
        }
        let (nf, owned) = self
            .state
            .owned
            .iter()
            .find(|(_, note)| note.position == position)
            .ok_or("Note is no longer available.")?;
        Ok((*nf, *owned, self.state.tree.path(position)?))
    }

    fn root_and_depth(&self) -> (Digest, usize) {
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &self.paged {
            return paged.root_and_depth();
        }
        (self.state.tree.root(), self.state.tree.depth())
    }

    fn pending_aad(&self) -> Vec<u8> {
        [
            b"SWIFT-PQ/SHKL/outbox/v2".as_slice(),
            &self.address.network,
            &note::encode(self.address.owner),
        ]
        .concat()
    }
    pub fn protect_pending(&self, pending: &Pending) -> Result<String> {
        let raw = Zeroizing::new(
            serde_json::to_vec(pending).map_err(|_| "Cannot encode pending transfer.")?,
        );
        let iv = entropy::<12>()?;
        let cipher = Aes256GcmSiv::new_from_slice(&self.pending_key).unwrap();
        let encrypted = cipher
            .encrypt(
                &Nonce::from(iv),
                Payload {
                    msg: &raw,
                    aad: &self.pending_aad(),
                },
            )
            .map_err(|_| "Cannot secure pending transfer.")?;
        Ok(encode([iv.as_slice(), &encrypted].concat()))
    }
    pub fn restore_pending(&self, value: &str) -> Result<Pending> {
        let encrypted = decode(value, 2 * wire::MAX_TX)?;
        let iv: [u8; 12] = encrypted
            .get(..12)
            .ok_or("Invalid pending transfer.")?
            .try_into()
            .unwrap();
        let cipher = Aes256GcmSiv::new_from_slice(&self.pending_key).unwrap();
        let raw = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(iv),
                    Payload {
                        msg: &encrypted[12..],
                        aad: &self.pending_aad(),
                    },
                )
                .map_err(|_| "Cannot authenticate pending transfer.")?,
        );
        serde_json::from_slice(&raw).map_err(|_| "Invalid pending transfer.")
    }

    pub fn summary(&self) -> serde_json::Value {
        let activity = self.state.activity.iter().rev().take(100).map(|row| {
            serde_json::json!({ "tx": row.tx, "amount": row.amount, "kind": row.kind, "seq": row.seq })
        }).collect::<Vec<_>>();
        serde_json::json!({ "balance": self.balance(), "seq": self.seq(), "notes": self.state.owned.len(),
            "activity": activity })
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn summary_checked(&self) -> Result<serde_json::Value> {
        if let Some(paged) = &self.paged {
            return paged.summary();
        }
        Ok(self.summary())
    }

    fn activity(&self, tx: &str) -> Result<Option<Activity>> {
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &self.paged {
            return paged.activity(tx);
        }
        Ok(self.state.activity.iter().find(|row| row.tx == tx).cloned())
    }

    fn transaction_seq(&self, id: &Id) -> Result<Option<usize>> {
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &self.paged {
            return paged.transaction_seq(id);
        }
        Ok(self.state.transactions.get(id).copied())
    }

    fn has_nullifier(&self, nf: &Digest) -> Result<bool> {
        #[cfg(any(test, target_arch = "wasm32"))]
        if let Some(paged) = &self.paged {
            return paged.has_nullifier(nf);
        }
        Ok(self.state.nullifiers.contains(nf))
    }

    pub fn verify_receipt(
        &self,
        tx: &str,
        receipt: &str,
        amount: u64,
    ) -> Result<serde_json::Value> {
        self.require_committed_scan()?;
        let tag: Id = hex_array(receipt)?;
        let row = self
            .activity(tx)?
            .ok_or("This transfer is absent from this wallet’s history.")?;
        if !row
            .receipt
            .is_some_and(|receipt| receipt.tag == tag && receipt.amount == amount)
            || !matches!(row.kind, ActivityKind::Sent | ActivityKind::Received)
        {
            return Err("The shared receipt does not match this wallet’s verified note.");
        }
        Ok(serde_json::json!({ "tx": row.tx, "seq": row.seq, "kind": row.kind, "amount": amount }))
    }

    pub fn export_receipt(&self, tx: &str) -> Result<serde_json::Value> {
        self.require_committed_scan()?;
        let row = self
            .activity(tx)?
            .filter(|row| row.kind == ActivityKind::Sent)
            .ok_or("This payment is absent from this wallet’s sent history.")?;
        let receipt = row
            .receipt
            .ok_or("This payment has no locally authenticated receipt.")?;
        Ok(
            serde_json::json!({ "tx": row.tx, "tag": hex::encode(receipt.tag), "amount": receipt.amount }),
        )
    }

    pub fn pending_outcome(&self, pending: &Pending) -> Result<serde_json::Value> {
        self.require_committed_scan()?;
        let bytes = decode(&pending.packet, wire::MAX_TX)?;
        let tx = Tx::parse_versioned(&bytes)?;
        let id = tx.id(self.address.network);
        if !tx.is_spend() || id != hex_array(&pending.tx)? {
            return Err("The pending transfer has inconsistent identification.");
        }
        if let Some(seq) = self.transaction_seq(&id)? {
            let expected = if pending.combined {
                ActivityKind::Combined
            } else {
                ActivityKind::Sent
            };
            let tag: Id = hex_array(&pending.receipt)?;
            let confirmed = self.activity(&pending.tx)?.is_some_and(|row| {
                row.seq == seq
                    && row.kind == expected
                    && row.receipt.is_some_and(|receipt| {
                        receipt.tag == tag && receipt.amount == u64::from(pending.amount)
                    })
            });
            if !confirmed {
                return Err(
                    "The committed transaction does not match this wallet’s pending receipt.",
                );
            }
            return Ok(serde_json::json!({ "state": "confirmed", "seq": seq }));
        }
        let conflicted =
            self.has_nullifier(&tx.nullifiers[0])? || self.has_nullifier(&tx.nullifiers[1])?;
        Ok(serde_json::json!({ "state": if conflicted { "conflicted" } else { "pending" } }))
    }

    fn require_committed_scan(&self) -> Result<()> {
        #[cfg(any(test, target_arch = "wasm32"))]
        if self.paged.as_ref().is_some_and(paging::Ledger::scanning) {
            return Err("The ledger scan is not committed yet.");
        }
        if self.before_scan.is_some() {
            Err("The ledger scan is not committed yet.")
        } else {
            Ok(())
        }
    }

    fn snapshot_aad(&self, checkpoint: &Checkpoint) -> Result<Vec<u8>> {
        let root: [u8; note::DIGEST_LEN] = hex_array(&checkpoint.root)?;
        let history: Id = hex_array(&checkpoint.history)?;
        let seq = u32::try_from(checkpoint.seq).map_err(|_| "Invalid wallet snapshot position.")?;
        Ok([
            b"SWIFT-PQ/SHKL/snapshot/v2".as_slice(),
            &self.address.network,
            &note::encode(self.address.owner),
            &Sha256::digest(self.treasury),
            &seq.to_le_bytes(),
            &root,
            &history,
        ]
        .concat())
    }

    pub fn snapshot(&mut self, checkpoint: &Checkpoint) -> Result<Option<String>> {
        if self.checkpoint(self.seq()).as_ref() != Some(checkpoint) {
            return Err("Wallet snapshot must match the current ledger checkpoint.");
        }
        #[cfg(any(test, target_arch = "wasm32"))]
        {
            let aad = self.snapshot_aad(checkpoint)?;
            if let Some(paged) = &mut self.paged {
                return paged.snapshot(&self.snapshot_key, &aad).map(Some);
            }
        }
        if self.seq() == 0 || self.state.tree.len() > note::CAPACITY {
            return Ok(None);
        }
        let plaintext_len = postcard::experimental::serialized_size(&self.state)
            .map_err(|_| "Cannot measure the wallet snapshot.")?;
        if plaintext_len > SNAPSHOT_LIMIT {
            return Ok(None);
        }
        let nonce = entropy::<12>()?;
        let mut bytes = Zeroizing::new(vec![0; 12 + plaintext_len + 16]);
        bytes[..12].copy_from_slice(&nonce);
        let (plaintext, tag_bytes) = bytes[12..].split_at_mut(plaintext_len);
        postcard::to_slice(&self.state, plaintext)
            .map_err(|_| "Cannot encode the wallet snapshot.")?;
        let cipher = Aes256GcmSiv::new_from_slice(&self.snapshot_key).unwrap();
        let tag = cipher
            .encrypt_in_place_detached(
                &Nonce::from(nonce),
                &self.snapshot_aad(checkpoint)?,
                plaintext,
            )
            .map_err(|_| "Cannot protect the wallet snapshot.")?;
        tag_bytes.copy_from_slice(&tag);
        Ok(Some(encode(bytes.as_slice())))
    }

    pub fn restore_snapshot(&mut self, checkpoint: &Checkpoint, sealed: &str) -> Result<()> {
        self.require_committed_scan()?;
        if self.seq() != 0 || checkpoint.seq == 0 || checkpoint.seq > note::CAPACITY {
            return Err("The wallet snapshot position is invalid.");
        }
        let mut encrypted = Zeroizing::new(decode(sealed, SNAPSHOT_LIMIT + 28)?);
        if !(28..=SNAPSHOT_LIMIT + 28).contains(&encrypted.len()) {
            return Err("Invalid wallet snapshot.");
        }
        let plaintext_len = encrypted.len() - 28;
        let (nonce, payload) = encrypted.split_at_mut(12);
        let (plaintext, tag) = payload.split_at_mut(plaintext_len);
        let cipher = Aes256GcmSiv::new_from_slice(&self.snapshot_key).unwrap();
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(nonce),
                &self.snapshot_aad(checkpoint)?,
                plaintext,
                aes_gcm_siv::Tag::from_slice(tag),
            )
            .map_err(|_| "Wallet snapshot authentication failed.")?;
        let (state, trailing) = postcard::take_from_bytes::<ScanState>(plaintext)
            .map_err(|_| "Invalid wallet snapshot.")?;
        if !trailing.is_empty()
            || state.roots.len() != checkpoint.seq + 1
            || state.history.len() != state.roots.len()
            || state.transactions.len() != checkpoint.seq
            || !state.tree.valid_snapshot()
            || state.tree.len() > note::CAPACITY
            || state.tree.root() != state.roots[checkpoint.seq]
            || state.checkpoint(checkpoint.seq).as_ref() != Some(checkpoint)
        {
            return Err("Wallet snapshot does not match its verified checkpoint.");
        }
        self.state = state;
        Ok(())
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn attach_storage(
        &mut self,
        files: Box<dyn crate::paged::Files>,
        checkpoint: Option<&Checkpoint>,
        sealed: Option<&str>,
    ) -> Result<bool> {
        self.require_committed_scan()?;
        if self.paged.is_some() || self.seq() != 0 {
            return Err("Attach wallet storage before scanning.");
        }
        let aad = checkpoint.map(|p| self.snapshot_aad(p)).transpose()?;
        let (ledger, restored) = paging::Ledger::open(
            files,
            &self.snapshot_key,
            checkpoint,
            aad.as_deref(),
            sealed,
        )?;
        self.paged = Some(ledger);
        Ok(restored)
    }

    #[cfg(all(target_arch = "wasm32", feature = "test-boundary"))]
    pub(crate) fn bootstrap_boundary(
        &mut self,
        network: &str,
        leaves: usize,
        checkpoint: &Checkpoint,
        frontier: &[String],
    ) -> Result<()> {
        if hex_array::<32>(network)? != self.address.network {
            return Err("Boundary fixture wallet network mismatch.");
        }
        self.paged
            .as_mut()
            .ok_or("Boundary fixture requires paged storage.")?
            .bootstrap_boundary(leaves, checkpoint, frontier)
    }
}

#[derive(Deserialize, Serialize)]
pub struct Pending {
    pub tx: String,
    pub packet: String,
    pub receipt: String,
    pub amount: u32,
    pub combined: bool,
    pub address: String,
}

#[cfg(test)]
mod tests {
    use ml_dsa::{Keypair, MlDsa87, SigningKey};

    use super::*;
    use crate::paged::tests::MemoryFiles;

    #[test]
    fn scan_rollback_restores_wallet_state_and_allows_replay() {
        let seed = [1; 32];
        let signing = SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::from(seed));
        let treasury = signing.verifying_key().encode().into();
        let mut wallet = Wallet::from_seed(&[2; 64], [3; 32], treasury).unwrap();
        let recipient = Wallet::from_seed(&[4; 64], [3; 32], treasury).unwrap();
        let issue = wire::mint(seed, &wallet.address, 50).unwrap();

        wallet.begin_scan().unwrap();
        wallet.scan(&issue).unwrap();
        wallet.finish_scan(false).unwrap();
        assert_eq!((wallet.seq(), wallet.balance()), (0, 0));
        wallet.scan(&issue).unwrap();

        let checkpoint = wallet.checkpoint(1).unwrap();
        let sealed = wallet.snapshot(&checkpoint).unwrap().unwrap();
        let mut restored = Wallet::from_seed(&[2; 64], [3; 32], treasury).unwrap();
        restored.restore_snapshot(&checkpoint, &sealed).unwrap();
        assert_eq!((restored.seq(), restored.balance()), (1, 50));

        let payment = wallet.prepare(&recipient.address, 13).unwrap();
        let packet = decode(&payment.packet, wire::MAX_TX).unwrap();
        wallet.begin_scan().unwrap();
        wallet.scan(&packet).unwrap();
        assert_eq!((wallet.seq(), wallet.balance()), (2, 37));
        wallet.finish_scan(false).unwrap();
        assert!(wallet.checkpoint(1) == Some(checkpoint));
        assert_eq!((wallet.seq(), wallet.balance()), (1, 50));
        assert_eq!(wallet.state.activity.len(), 1);

        wallet.begin_scan().unwrap();
        wallet.scan(&packet).unwrap();
        wallet.finish_scan(true).unwrap();
        restored.scan(&packet).unwrap();
        assert!(wallet.checkpoint(2) == restored.checkpoint(2));
        assert_eq!((wallet.seq(), wallet.balance()), (2, 37));
    }

    #[test]
    fn snapshot_over_limit_is_skipped() {
        let mut wallet = Wallet::from_seed(&[1; 64], [2; 32], [0; wire::TREASURY_LEN]).unwrap();
        wallet.state.roots.push(wallet.state.tree.root());
        wallet.state.history.push([0; 32]);
        wallet.state.activity.push(Activity {
            tx: "a".repeat(SNAPSHOT_LIMIT),
            amount: 1,
            kind: ActivityKind::Issued,
            seq: 1,
            receipt: None,
        });
        let checkpoint = wallet.checkpoint(1).unwrap();
        assert!(wallet.snapshot(&checkpoint).unwrap().is_none());
    }

    #[test]
    fn paged_wallet_matches_dense_history_and_can_spend_after_restore() {
        let seed = [11; 32];
        let signing = SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::from(seed));
        let treasury = signing.verifying_key().encode().into();
        let network = [12; 32];
        let sender_seed = [13; 64];
        let recipient = Wallet::from_seed(&[14; 64], network, treasury).unwrap();
        let mut dense = Wallet::from_seed(&sender_seed, network, treasury).unwrap();
        let mut paged = Wallet::from_seed(&sender_seed, network, treasury).unwrap();
        let files = MemoryFiles::default();
        assert!(
            !paged
                .attach_storage(Box::new(files.clone()), None, None)
                .unwrap()
        );

        paged.begin_scan().unwrap();
        for amount in [11, 37, 12, 19] {
            let issue = wire::mint(seed, &paged.address, amount).unwrap();
            dense.scan(&issue).unwrap();
            paged.scan(&issue).unwrap();
            assert!(dense.checkpoint(dense.seq()) == paged.checkpoint(paged.seq()));
        }
        let checkpoint = paged.checkpoint(paged.seq()).unwrap();
        let cache = paged.snapshot(&checkpoint).unwrap().unwrap();
        paged.finish_scan(true).unwrap();

        let mut recovered = Wallet::from_seed(&sender_seed, network, treasury).unwrap();
        assert!(
            recovered
                .attach_storage(Box::new(files.clone()), Some(&checkpoint), Some(&cache))
                .unwrap()
        );
        assert_eq!(recovered.summary_checked().unwrap(), dense.summary());
        assert!(recovered.checkpoint(2) == dense.checkpoint(2));

        let payment = recovered.prepare(&recipient.address, 45).unwrap();
        let packet = decode(&payment.packet, wire::MAX_TX).unwrap();
        recovered.begin_scan().unwrap();
        recovered.scan(&packet).unwrap();
        recovered.finish_scan(false).unwrap();
        assert_eq!(recovered.summary_checked().unwrap(), dense.summary());

        recovered.begin_scan().unwrap();
        recovered.scan(&packet).unwrap();
        dense.scan(&packet).unwrap();
        assert_eq!(recovered.summary_checked().unwrap(), dense.summary());
        let latest = recovered.checkpoint(recovered.seq()).unwrap();
        assert!(Some(latest.clone()) == dense.checkpoint(5));
        recovered.snapshot(&latest).unwrap();
        recovered.finish_scan(true).unwrap();
        assert_eq!(
            recovered.export_receipt(&payment.tx).unwrap(),
            dense.export_receipt(&payment.tx).unwrap()
        );
        assert_eq!(
            recovered.pending_outcome(&payment).unwrap()["state"],
            "confirmed"
        );
    }
}

fn scan_activity(
    id: Id,
    seq: usize,
    spend: bool,
    spent: u64,
    openings: [Option<Note>; 2],
) -> Option<Activity> {
    let mine = openings
        .into_iter()
        .flatten()
        .map(|note| u64::from(note.amount))
        .sum::<u64>();
    let receipt = |note: Note| Receipt {
        tag: note.receipt,
        amount: u64::from(note.amount),
    };
    if !spend {
        openings[0]
            .filter(|note| note.amount > 0)
            .map(|note| (ActivityKind::Issued, u64::from(note.amount), None))
    } else if spent > 0 {
        match spent.cmp(&mine) {
            std::cmp::Ordering::Greater => {
                let amount = spent - mine;
                Some((
                    ActivityKind::Sent,
                    amount,
                    openings[1].map(|note| Receipt {
                        tag: note.receipt,
                        amount,
                    }),
                ))
            }
            std::cmp::Ordering::Equal => Some((
                ActivityKind::Combined,
                0,
                openings[0]
                    .zip(openings[1])
                    .filter(|(a, b)| a.receipt == b.receipt)
                    .map(|(a, _)| receipt(a)),
            )),
            std::cmp::Ordering::Less => Some((ActivityKind::Received, mine - spent, None)),
        }
    } else {
        (mine > 0).then(|| {
            (
                ActivityKind::Received,
                mine,
                openings[0].filter(|note| note.amount > 0).map(receipt),
            )
        })
    }
    .map(|(kind, amount, receipt)| Activity {
        tx: hex::encode(id),
        seq,
        kind,
        amount,
        receipt,
    })
}
