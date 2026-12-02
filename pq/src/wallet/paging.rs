use super::*;
use crate::paged::{Files, Root, Store};

const PREFIX: &str = "swp1.";
const STORAGE_ERROR: &str = "The local wallet storage is inconsistent.";
const TREE: u8 = 1;
const CHECKPOINT: u8 = 2;
const TX: u8 = 3;
const ANCHOR: u8 = 4;
const COMMITMENT: u8 = 5;
const NULLIFIER: u8 = 6;
const OWNED: u8 = 7;
const POSITION: u8 = 8;
const AMOUNT: u8 = 9;
const ACTIVITY: u8 = 10;
const CHUNK: usize = 5;

#[derive(Clone, Copy, Deserialize, Serialize)]
struct Tip {
    seq: u32,
    leaves: u32,
    root: Digest,
    history: Id,
    balance: u64,
    notes: u32,
}

impl Tip {
    fn initial(root: Digest) -> Self {
        Self {
            seq: 0,
            leaves: 0,
            root,
            history: [0; 32],
            balance: 0,
            notes: 0,
        }
    }
    fn checkpoint(self) -> Checkpoint {
        Checkpoint {
            seq: self.seq as usize,
            root: hex::encode(note::encode(self.root)),
            history: hex::encode(self.history),
        }
    }
    fn depth(self) -> usize {
        [
            note::DEPTH,
            note::EXPANDED_DEPTH,
            note::DEPTH_V4,
            note::DEPTH_V5,
        ]
        .into_iter()
        .find(|d| self.leaves as usize <= 1 << d)
        .unwrap_or(note::MAX_DEPTH)
    }
}

#[derive(Deserialize, Serialize)]
struct Manifest {
    root: Root,
    tip: Tip,
}

pub(super) struct Ledger {
    store: Store,
    tip: Tip,
    before: Option<Tip>,
    invalid_stage: bool,
    empty: [Digest; note::MAX_DEPTH + 1],
}

fn key(kind: u8, bytes: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(1 + bytes.len());
    result.push(kind);
    result.extend_from_slice(bytes);
    result
}

fn numbered(kind: u8, position: usize) -> Vec<u8> {
    key(kind, &(position as u32).to_be_bytes())
}

fn amount_key(amount: u32, position: usize) -> Vec<u8> {
    let mut output = key(AMOUNT, &amount.to_be_bytes());
    output.extend_from_slice(&(position as u32).to_be_bytes());
    output
}

fn load<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    postcard::from_bytes(bytes).map_err(|_| STORAGE_ERROR)
}

fn save<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    postcard::to_allocvec(value).map_err(|_| STORAGE_ERROR)
}

fn manifest_aad(aad: &[u8]) -> Vec<u8> {
    [b"SWIFT-PQ/SHKL/paged-manifest/v1".as_slice(), aad].concat()
}

impl Ledger {
    pub(super) fn open(
        files: Box<dyn Files>,
        key: &[u8; 32],
        expected: Option<&Checkpoint>,
        aad: Option<&[u8]>,
        sealed: Option<&str>,
    ) -> Result<(Self, bool)> {
        let page_key = Hkdf::<Sha256>::new(None, key);
        let mut derived = Zeroizing::new([0u8; 32]);
        page_key
            .expand(b"SWIFT-PQ/SHKL/paged-storage/v1", derived.as_mut())
            .map_err(|_| STORAGE_ERROR)?;
        let mut empty = [EMPTY; note::MAX_DEPTH + 1];
        for level in 0..note::MAX_DEPTH {
            empty[level + 1] = note::branch(empty[level], empty[level]);
        }
        let mut ledger = Self {
            store: Store::open(files, &derived, Root::default())?,
            tip: Tip::initial(empty[note::DEPTH]),
            before: None,
            invalid_stage: false,
            empty,
        };
        if let (Some(expected), Some(aad), Some(data)) =
            (expected, aad, sealed.and_then(|s| s.strip_prefix(PREFIX)))
        {
            let candidate = (|| {
                let encrypted = decode(data, 700)?;
                let nonce = encrypted.get(..12).ok_or(STORAGE_ERROR)?;
                let cipher = Aes256GcmSiv::new_from_slice(key).unwrap();
                let clear = Zeroizing::new(
                    cipher
                        .decrypt(
                            Nonce::from_slice(nonce),
                            Payload {
                                msg: &encrypted[12..],
                                aad: &manifest_aad(aad),
                            },
                        )
                        .map_err(|_| STORAGE_ERROR)?,
                );
                let manifest: Manifest = load(&clear)?;
                if &manifest.tip.checkpoint() != expected
                    || manifest.tip.leaves as usize > note::MAX_CAPACITY
                {
                    return Err(STORAGE_ERROR);
                }
                ledger.store.load(manifest.root)?;
                Ok(manifest.tip)
            })();
            if let Ok(tip) = candidate {
                ledger.tip = tip;
                return Ok((ledger, true));
            }
        }
        ledger.store.load(Root::default())?;
        ledger.store.clear()?;
        Ok((ledger, false))
    }

    pub(super) fn snapshot(&mut self, key: &[u8; 32], aad: &[u8]) -> Result<String> {
        if self.invalid_stage {
            return Err(STORAGE_ERROR);
        }
        let manifest = Manifest {
            root: self.store.snapshot()?,
            tip: self.tip,
        };
        let nonce = entropy::<12>()?;
        let clear = Zeroizing::new(save(&manifest)?);
        let cipher = Aes256GcmSiv::new_from_slice(key).unwrap();
        let encrypted = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &clear,
                    aad: &manifest_aad(aad),
                },
            )
            .map_err(|_| STORAGE_ERROR)?;
        Ok(format!(
            "{PREFIX}{}",
            encode([nonce.as_slice(), &encrypted].concat())
        ))
    }

    pub(super) fn begin(&mut self) -> Result<()> {
        self.store.begin()?;
        self.before = Some(self.tip);
        self.invalid_stage = false;
        Ok(())
    }

    pub(super) fn finish(&mut self, commit: bool) -> Result<()> {
        let before = self.before.ok_or("No ledger scan is in progress.")?;
        if commit && self.invalid_stage {
            return Err(STORAGE_ERROR);
        }
        self.store.finish(commit)?;
        if !commit {
            self.tip = before
        }
        self.before = None;
        Ok(())
    }

    pub(super) fn scanning(&self) -> bool {
        self.before.is_some()
    }
    pub(super) fn seq(&self) -> usize {
        self.tip.seq as usize
    }
    pub(super) fn balance(&self) -> u64 {
        self.tip.balance
    }
    pub(super) fn root_and_depth(&self) -> (Digest, usize) {
        (self.tip.root, self.tip.depth())
    }

    pub(super) fn checkpoint(&self, seq: usize) -> Result<Option<Checkpoint>> {
        if seq > self.seq() {
            return Ok(None);
        }
        if seq == self.seq() {
            return Ok(Some(self.tip.checkpoint()));
        }
        if seq == 0 {
            return Ok(Some(Tip::initial(self.empty[note::DEPTH]).checkpoint()));
        }
        let Some(raw) = self.store.get(&numbered(CHECKPOINT, seq))? else {
            return Ok(None);
        };
        let (root, history): (Digest, Id) = load(&raw)?;
        Ok(Some(Checkpoint {
            seq,
            root: hex::encode(note::encode(root)),
            history: hex::encode(history),
        }))
    }

    fn contains(&self, kind: u8, value: Digest) -> Result<bool> {
        Ok(self.store.get(&key(kind, &note::encode(value)))?.is_some())
    }
    fn insert(&mut self, kind: u8, value: Digest) -> Result<()> {
        self.store.put(key(kind, &note::encode(value)), vec![1])
    }

    pub(super) fn has_nullifier(&self, nf: &Digest) -> Result<bool> {
        self.contains(NULLIFIER, *nf)
    }
    pub(super) fn transaction_seq(&self, id: &Id) -> Result<Option<usize>> {
        self.store
            .get(&key(TX, id))?
            .as_deref()
            .map(load)
            .transpose()
    }

    fn leaf_key(level: usize, index: usize) -> Vec<u8> {
        let mut out = numbered(TREE, index / CHUNK);
        out.insert(1, level as u8);
        out
    }

    fn node(&self, level: usize, index: usize, leaves: usize) -> Result<Digest> {
        if index >= leaves.div_ceil(1 << level) {
            return Ok(self.empty[level]);
        }
        let block = self
            .store
            .get(&Self::leaf_key(level, index))?
            .ok_or(STORAGE_ERROR)?;
        let offset = index % CHUNK * note::DIGEST_LEN;
        note::decode(
            block
                .get(offset..offset + note::DIGEST_LEN)
                .ok_or(STORAGE_ERROR)?,
        )
    }

    fn set_node(&mut self, level: usize, index: usize, digest: Digest) -> Result<()> {
        let key = Self::leaf_key(level, index);
        let mut block = self
            .store
            .get(&key)?
            .unwrap_or_else(|| vec![0; CHUNK * note::DIGEST_LEN]);
        let offset = index % CHUNK * note::DIGEST_LEN;
        block
            .get_mut(offset..offset + note::DIGEST_LEN)
            .ok_or(STORAGE_ERROR)?
            .copy_from_slice(&note::encode(digest));
        self.store.put(key, block)
    }

    fn append(&mut self, leaf: Digest) -> Result<usize> {
        let leaves = self.tip.leaves as usize + 1;
        let position = leaves - 1;
        let mut index = position;
        let mut node = leaf;
        self.tip.leaves += 1;
        for level in 0..=self.tip.depth() {
            self.set_node(level, index, node)?;
            if level == self.tip.depth() {
                break;
            }
            node = if index & 1 == 0 {
                note::branch(node, self.empty[level])
            } else {
                note::branch(self.node(level, index - 1, leaves)?, node)
            };
            index >>= 1;
        }
        self.tip.root = node;
        Ok(position)
    }

    fn owned(&self, nf: Digest) -> Result<Option<Owned>> {
        self.store
            .get(&key(OWNED, &note::encode(nf)))?
            .as_deref()
            .map(load)
            .transpose()
    }

    fn delete_owned(&mut self, nf: Digest, owned: Owned) -> Result<()> {
        self.store.put(key(OWNED, &note::encode(nf)), vec![])?;
        self.store.put(numbered(POSITION, owned.position), vec![])?;
        self.store
            .put(amount_key(owned.note.amount, owned.position), vec![])?;
        self.tip.notes -= 1;
        self.tip.balance -= u64::from(owned.note.amount);
        Ok(())
    }

    fn add_owned(&mut self, nf: Digest, owned: Owned) -> Result<()> {
        self.store
            .put(key(OWNED, &note::encode(nf)), save(&owned)?)?;
        self.store.put(
            numbered(POSITION, owned.position),
            note::encode(nf).to_vec(),
        )?;
        self.store
            .put(amount_key(owned.note.amount, owned.position), vec![1])?;
        self.tip.notes += 1;
        self.tip.balance += u64::from(owned.note.amount);
        Ok(())
    }

    pub(super) fn input_at(&self, position: usize) -> Result<(Digest, Owned, note::Path)> {
        let raw = self
            .store
            .get(&numbered(POSITION, position))?
            .ok_or("Note is no longer available.")?;
        let nf = note::decode(&raw)?;
        let owned = self.owned(nf)?.ok_or(STORAGE_ERROR)?;
        let mut path = [(EMPTY, false); note::MAX_DEPTH];
        let mut index = position;
        for (level, step) in path.iter_mut().enumerate() {
            *step = if level < self.tip.depth() {
                (
                    self.node(level, index ^ 1, self.tip.leaves as usize)?,
                    index & 1 == 1,
                )
            } else {
                (self.empty[level], false)
            };
            index >>= 1;
        }
        Ok((nf, owned, path))
    }

    fn seek_amount(&self, from: &[u8], upward: bool) -> Result<Option<(u32, usize, Vec<u8>)>> {
        let Some((key, _)) = self.store.seek(from, upward)? else {
            return Ok(None);
        };
        if key.first() != Some(&AMOUNT) {
            return Ok(None);
        }
        if key.len() != 9 {
            return Err(STORAGE_ERROR);
        }
        let amount = u32::from_be_bytes(key[1..5].try_into().unwrap());
        let position = u32::from_be_bytes(key[5..9].try_into().unwrap()) as usize;
        Ok(Some((amount, position, key)))
    }

    pub(super) fn select(&self, amount: u32) -> Result<[Option<usize>; 2]> {
        let at_least = key(AMOUNT, &amount.to_be_bytes());
        if let Some((_, position, _)) = self.seek_amount(&at_least, true)? {
            return Ok([Some(position), None]);
        }
        let high = self.seek_amount(&[AMOUNT + 1], false)?;
        if let Some((high_amount, high_pos, high_key)) = high {
            let minimum = key(AMOUNT, &amount.saturating_sub(high_amount).to_be_bytes());
            if let Some((_, low_pos, low_key)) = self.seek_amount(&minimum, true)?
                && low_key < high_key
            {
                return Ok([Some(low_pos), Some(high_pos)]);
            }
        }
        Err("No two available notes cover this payment. Combine notes and try again.")
    }

    pub(super) fn combine(&self) -> Result<(u32, [Option<usize>; 2])> {
        let insufficient = "At least two notes are needed to combine.";
        let (first, first_position, key) =
            self.seek_amount(&[AMOUNT], true)?.ok_or(insufficient)?;
        let (second, second_position, _) = self.seek_amount(&key, true)?.ok_or(insufficient)?;
        let amount = first
            .checked_add(second)
            .ok_or("These notes are too large to combine.")?;
        Ok((amount, [Some(first_position), Some(second_position)]))
    }

    pub(super) fn scan(
        &mut self,
        tx: Tx<'_>,
        address: &Address,
        view: &DecapsulationKey1024,
        secret: Digest,
        treasury: &[u8; wire::TREASURY_LEN],
    ) -> Result<()> {
        if !self.scanning() || self.invalid_stage {
            return Err("Start a valid ledger scan first.");
        }
        let result = self.scan_one(tx, address, view, secret, treasury);
        self.invalid_stage |= result.is_err();
        result
    }

    fn scan_one(
        &mut self,
        tx: Tx<'_>,
        address: &Address,
        view: &DecapsulationKey1024,
        secret: Digest,
        treasury: &[u8; wire::TREASURY_LEN],
    ) -> Result<()> {
        if tx
            .spend_version()
            .is_some_and(|version| (self.tip.leaves as usize) < version.minimum_leaves())
        {
            return Err("Expanded-tree spends are unavailable until ledger promotion.");
        }
        tx.verify(address.network, treasury)?;
        let id = tx.id(address.network);
        if self.transaction_seq(&id)?.is_some() {
            return Err("Ledger repeats a transaction.");
        }
        let spend = tx.is_spend();
        let count = if spend { 2 } else { 1 };
        if self.tip.leaves as usize + count > note::MAX_CAPACITY {
            return Err("Ledger exceeds tree capacity.");
        }
        for out in &tx.outputs[..count] {
            if self.contains(COMMITMENT, *out)? {
                return Err("Ledger repeats a note commitment.");
            }
        }
        if spend
            && (!self.contains(ANCHOR, tx.root)?
                || self.has_nullifier(&tx.nullifiers[0])?
                || self.has_nullifier(&tx.nullifiers[1])?)
        {
            return Err("Ledger contains an unknown anchor or a double spend.");
        }
        let openings: [Option<Note>; 2] = std::array::from_fn(|i| {
            (i < count)
                .then(|| wire::open(address, view, tx.nonce, i as u8, tx.output(i)))
                .flatten()
        });
        let mut spent = 0;
        if spend {
            for nf in tx.nullifiers {
                self.insert(NULLIFIER, nf)?;
                if let Some(owned) = self.owned(nf)? {
                    spent += u64::from(owned.note.amount);
                    self.delete_owned(nf, owned)?;
                }
            }
        }
        for (i, opening) in openings.into_iter().take(count).enumerate() {
            let commitment = tx.outputs[i];
            let position = self.append(commitment)?;
            self.insert(COMMITMENT, commitment)?;
            if let Some(note) = opening.filter(|note| note.amount > 0) {
                let nf = note::nullifier(secret, commitment);
                if !self.has_nullifier(&nf)? {
                    if let Some(previous) = self.owned(nf)? {
                        self.delete_owned(nf, previous)?
                    }
                    self.add_owned(nf, Owned { note, position })?;
                }
            }
        }
        self.tip.seq += 1;
        self.tip.history = wire::history_step(
            self.tip.history,
            address.network,
            self.tip.seq,
            id,
            note::encode(self.tip.root),
        );
        let seq = self.seq();
        self.insert(ANCHOR, self.tip.root)?;
        self.store.put(
            numbered(CHECKPOINT, seq),
            save(&(self.tip.root, self.tip.history))?,
        )?;
        self.store.put(key(TX, &id), save(&seq)?)?;
        if let Some(row) = scan_activity(id, seq, spend, spent, openings) {
            self.store.put(numbered(ACTIVITY, seq), save(&row)?)?;
        }
        Ok(())
    }

    pub(super) fn activity(&self, tx: &str) -> Result<Option<Activity>> {
        let Ok(id) = hex_array(tx) else {
            return Ok(None);
        };
        let Some(seq) = self.transaction_seq(&id)? else {
            return Ok(None);
        };
        self.store
            .get(&numbered(ACTIVITY, seq))?
            .as_deref()
            .map(load)
            .transpose()
    }

    pub(super) fn summary(&self) -> Result<serde_json::Value> {
        let mut bound = vec![ACTIVITY + 1];
        let mut activity = Vec::new();
        for _ in 0..100 {
            let Some((key, raw)) = self.store.seek(&bound, false)? else {
                break;
            };
            if key.first() != Some(&ACTIVITY) {
                break;
            }
            let row: Activity = load(&raw)?;
            activity.push(serde_json::json!({ "tx": row.tx, "amount": row.amount, "kind": row.kind, "seq": row.seq }));
            bound = key;
        }
        Ok(
            serde_json::json!({ "balance": self.balance(), "seq": self.seq(), "notes": self.tip.notes, "activity": activity }),
        )
    }

    #[cfg(all(target_arch = "wasm32", feature = "test-boundary"))]
    pub(super) fn bootstrap_boundary(
        &mut self,
        leaves: usize,
        checkpoint: &Checkpoint,
        frontier: &[String],
    ) -> Result<()> {
        if self.seq() != 0
            || leaves != note::EXPANDED_CAPACITY - 1
            || checkpoint.seq != 524_288
            || frontier.len() != note::EXPANDED_DEPTH
        {
            return Err("Invalid synthetic boundary fixture.");
        }
        let mut root = EMPTY;
        let mut peaks = Vec::new();
        for (level, digest) in frontier.iter().enumerate() {
            let digest = note::decode(&hex_array::<{ note::DIGEST_LEN }>(digest)?)?;
            root = note::branch(digest, root);
            peaks.push(digest);
            let _ = level;
        }
        if root != note::decode(&hex_array::<{ note::DIGEST_LEN }>(&checkpoint.root)?)? {
            return Err("Synthetic frontier root mismatch.");
        }
        let history = hex_array(&checkpoint.history)?;
        self.begin()?;
        let result = (|| {
            for (level, digest) in peaks.into_iter().enumerate() {
                self.set_node(level, (leaves >> level) - 1, digest)?;
            }
            self.insert(ANCHOR, root)?;
            self.store.put(
                numbered(CHECKPOINT, checkpoint.seq),
                save(&(root, history))?,
            )?;
            self.tip = Tip {
                seq: checkpoint.seq as u32,
                leaves: leaves as u32,
                root,
                history,
                balance: 0,
                notes: 0,
            };
            Ok(())
        })();
        if result.is_ok() {
            self.store.snapshot()?;
        }
        self.finish(result.is_ok())?;
        result
    }
}
