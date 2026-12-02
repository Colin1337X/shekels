use std::{collections::HashSet, panic::catch_unwind, slice};

use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa87, Signature, Signer, SigningKey, Verifier, VerifyingKey,
};
use zeroize::Zeroizing;

use crate::{
    Result,
    note::{self, Digest, Tree},
    wire::{self, Id, Tx},
};

const MAGIC: &[u8; 8] = b"SWMIGv1\0";
pub const MANIFEST_LEN: usize =
    8 + wire::ID_LEN + wire::TREASURY_LEN + 8 + note::DIGEST_LEN + 2 * wire::ID_LEN;
pub const APPROVAL_LEN: usize = MANIFEST_LEN + wire::SIGNATURE_LEN;
const DOMAIN: &[u8] = b"SWIFT-PQ/SHKL/offline-migration-approval/v1";

fn manifest_treasury(manifest: &[u8]) -> Result<&[u8]> {
    if manifest.len() != MANIFEST_LEN || &manifest[..8] != MAGIC {
        return Err("Invalid migration manifest.");
    }
    let end = 8 + wire::ID_LEN + wire::TREASURY_LEN;
    let seq = u32::from_le_bytes(manifest[end..end + 4].try_into().unwrap()) as usize;
    let leaves = u32::from_le_bytes(manifest[end + 4..end + 8].try_into().unwrap()) as usize;
    let _ = note::decode(&manifest[end + 8..end + 8 + note::DIGEST_LEN])?;
    if seq > leaves || leaves > note::CAPACITY || leaves > 2 * seq {
        return Err("Invalid migration manifest counts.");
    }
    Ok(&manifest[8 + wire::ID_LEN..end])
}

pub fn approve(seed: [u8; 32], manifest: &[u8]) -> Result<Vec<u8>> {
    let seed = Zeroizing::new(seed);
    let treasury = manifest_treasury(manifest)?;
    let signing = SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::from(*seed));
    if signing.verifying_key().encode().as_slice() != treasury {
        return Err("The treasury seed does not match the migration manifest.");
    }
    let signature: Signature<MlDsa87> = signing.sign(&[DOMAIN, manifest].concat());
    Ok([manifest, signature.encode().as_slice()].concat())
}

fn verify_approval(approval: &[u8], treasury: &[u8]) -> Result<()> {
    if approval.len() != APPROVAL_LEN {
        return Err("Invalid migration approval size.");
    }
    let (manifest, signature) = approval.split_at(MANIFEST_LEN);
    if manifest_treasury(manifest)? != treasury {
        return Err("Incorrect migration treasury key.");
    }
    let key = EncodedVerifyingKey::<MlDsa87>::try_from(treasury)
        .map_err(|_| "Invalid migration treasury key.")?;
    let signature = Signature::<MlDsa87>::try_from(signature)
        .map_err(|_| "Invalid migration approval signature.")?;
    VerifyingKey::<MlDsa87>::decode(&key)
        .verify(&[DOMAIN, manifest].concat(), &signature)
        .map_err(|_| "Invalid migration approval signature.")
}

struct Scan {
    seq: u32,
    network: Id,
    treasury: [u8; wire::TREASURY_LEN],
    history: Id,
    packets: Id,
    tree: Tree,
    anchors: HashSet<Digest>,
    commitments: HashSet<Digest>,
    nullifiers: HashSet<Digest>,
}

impl Scan {
    fn new(network: Id, treasury: [u8; wire::TREASURY_LEN]) -> Self {
        Self {
            seq: 0,
            network,
            treasury,
            history: [0; 32],
            packets: [0; 32],
            tree: Tree::default(),
            anchors: HashSet::new(),
            commitments: HashSet::new(),
            nullifiers: HashSet::new(),
        }
    }

    fn push(&mut self, seq: u32, id: Id, packet: &[u8]) -> Result<()> {
        if seq != self.seq + 1 {
            return Err("Migration record sequences are not contiguous.");
        }
        let tx = Tx::parse(packet)?;
        if tx.kind != wire::MINT && tx.kind != wire::SPEND || tx.id(self.network) != id {
            return Err("Migration record ID or kind is invalid.");
        }
        tx.verify(self.network, &self.treasury)?;
        let count = if tx.kind == wire::MINT { 1 } else { 2 };
        if self.tree.len() + count > note::CAPACITY
            || tx.outputs[..count]
                .iter()
                .any(|value| self.commitments.contains(value))
        {
            return Err("Migration ledger repeats a commitment or exceeds legacy capacity.");
        }
        if tx.kind == wire::SPEND {
            if !self.anchors.contains(&tx.root)
                || tx
                    .nullifiers
                    .iter()
                    .any(|value| self.nullifiers.contains(value))
            {
                return Err("Migration ledger has an unknown anchor or a double spend.");
            }
            self.nullifiers.extend(tx.nullifiers);
        }
        for &output in &tx.outputs[..count] {
            self.tree.append(output)?;
            self.commitments.insert(output);
        }
        let root = self.tree.root();
        self.anchors.insert(root);
        self.history = wire::history_step(self.history, self.network, seq, id, note::encode(root));
        self.packets = wire::hash(&[
            b"SWIFT-PQ/SHKL/migration/packet/v1",
            &self.packets,
            &seq.to_le_bytes(),
            packet,
        ]);
        self.seq = seq;
        Ok(())
    }

    fn manifest(&self) -> [u8; MANIFEST_LEN] {
        [
            MAGIC.as_slice(),
            &self.network,
            &self.treasury,
            &self.seq.to_le_bytes(),
            &(self.tree.len() as u32).to_le_bytes(),
            &note::encode(self.tree.root()),
            &self.history,
            &self.packets,
        ]
        .concat()
        .try_into()
        .unwrap()
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_migration_scan(
    network: *const Id,
    treasury: *const [u8; wire::TREASURY_LEN],
) -> *mut Scan {
    if network.is_null() || treasury.is_null() {
        return std::ptr::null_mut();
    }
    catch_unwind(|| {
        Box::into_raw(Box::new(Scan::new(unsafe { *network }, unsafe {
            *treasury
        })))
    })
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_migration_push(
    scan: *mut Scan,
    seq: u32,
    id: *const Id,
    packet: *const u8,
    len: usize,
) -> i32 {
    if scan.is_null() || id.is_null() || packet.is_null() || len == 0 || len > wire::MAX_TX {
        return 0;
    }
    i32::from(
        catch_unwind(|| {
            unsafe { (*scan).push(seq, *id, slice::from_raw_parts(packet, len)) }.is_ok()
        })
        .unwrap_or(false),
    )
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_migration_manifest(
    scan: *const Scan,
    output: *mut [u8; MANIFEST_LEN],
) -> i32 {
    if scan.is_null() || output.is_null() {
        return 0;
    }
    i32::from(catch_unwind(|| unsafe { output.write((*scan).manifest()) }).is_ok())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_migration_free(scan: *mut Scan) {
    if !scan.is_null() {
        drop(unsafe { Box::from_raw(scan) });
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_migration_verify(
    approval: *const [u8; APPROVAL_LEN],
    treasury: *const [u8; wire::TREASURY_LEN],
) -> i32 {
    if approval.is_null() || treasury.is_null() {
        return 0;
    }
    i32::from(
        catch_unwind(|| verify_approval(unsafe { &*approval }, unsafe { &*treasury }).is_ok())
            .unwrap_or(false),
    )
}
