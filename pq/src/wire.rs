use aes_gcm_siv::{
    Aes256GcmSiv, Nonce,
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use ml_kem::{
    B32, Ciphertext, DecapsulationKey1024, EncapsulationKey1024,
    kem::{Decapsulate, KeyExport},
};
use sha2::Sha512;
use sha3::{Digest as _, Sha3_256};
use zeroize::Zeroizing;

use crate::note::{self, DIGEST_LEN, Digest, EMPTY};
use crate::proof::{self, Statement};
use crate::{Result, entropy};

pub const MINT: u8 = 1;
pub const SPEND: u8 = 2;
pub const SPEND_V3: u8 = 3;
pub const SPEND_V4: u8 = 4;
pub const SPEND_V5: u8 = 5;

pub const fn spend_kind(version: proof::Version) -> u8 {
    match version {
        proof::Version::V2 => SPEND,
        proof::Version::V3 => SPEND_V3,
        proof::Version::V4 => SPEND_V4,
        proof::Version::V5 => SPEND_V5,
    }
}
pub const ID_LEN: usize = 32;
pub const KEM_LEN: usize = 1568;
pub const TREASURY_LEN: usize = 2592;
pub const SIGNATURE_LEN: usize = 4627;
const NOTE_LEN: usize = DIGEST_LEN + 4 + 32;
pub const ENVELOPE_LEN: usize = KEM_LEN + 12 + NOTE_LEN + 16;
pub const OUTPUT_LEN: usize = DIGEST_LEN + ENVELOPE_LEN;
const HEADER: usize = 1 + ID_LEN;
pub const MINT_BODY: usize = HEADER + OUTPUT_LEN;
pub const SPEND_BODY: usize = HEADER + 3 * DIGEST_LEN + 2 * OUTPUT_LEN;
pub const MAX_TX: usize = SPEND_BODY + proof::MAX_PROOF;
pub type Id = [u8; ID_LEN];

pub fn hash(parts: &[&[u8]]) -> Id {
    let mut h = Sha3_256::new();
    for bytes in parts {
        h.update(bytes);
    }
    h.finalize().into()
}

pub fn history_step(
    previous: Id,
    network: Id,
    seq: u32,
    txid: Id,
    root: [u8; note::DIGEST_LEN],
) -> Id {
    hash(&[
        b"SWIFT-PQ/SHKL/history/v1",
        &network,
        &previous,
        &seq.to_le_bytes(),
        &txid,
        &root,
    ])
}

#[derive(Clone)]
pub struct Address {
    pub network: Id,
    pub owner: Digest,
    pub kem: EncapsulationKey1024,
}
impl Address {
    pub fn encode(&self) -> String {
        let mut bytes = Vec::with_capacity(ID_LEN + DIGEST_LEN + KEM_LEN);
        bytes.extend(self.network);
        bytes.extend(note::encode(self.owner));
        bytes.extend(self.kem.to_bytes());
        format!("sw2_{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn decode(text: &str) -> Result<Self> {
        let data = text
            .strip_prefix("sw2_")
            .filter(|t| t.len() == 2198)
            .ok_or("Invalid SHKL address.")?;
        let bytes = URL_SAFE_NO_PAD
            .decode(data)
            .map_err(|_| "Invalid SHKL address.")?;
        if bytes.len() != ID_LEN + DIGEST_LEN + KEM_LEN {
            return Err("Invalid SHKL address.");
        }
        let owner = note::decode(&bytes[ID_LEN..ID_LEN + DIGEST_LEN])?;
        if owner == EMPTY {
            return Err("Invalid SHKL ownership key.");
        }
        let key = (&bytes[ID_LEN + DIGEST_LEN..])
            .try_into()
            .map_err(|_| "Invalid SHKL receipt key.")?;
        let kem = EncapsulationKey1024::new(key).map_err(|_| "Invalid SHKL receipt key.")?;
        Ok(Self {
            network: bytes[..ID_LEN].try_into().unwrap(),
            owner,
            kem,
        })
    }
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct Note {
    pub rho: Digest,
    pub amount: u32,
    pub receipt: Id,
}

fn aad(network: Id, nonce: Id, slot: u8, commitment: Digest) -> Vec<u8> {
    [
        b"SWIFT-PQ/SHKL/note/v2".as_slice(),
        &network,
        &nonce,
        &[slot],
        &note::encode(commitment),
    ]
    .concat()
}

fn envelope_key(shared: &[u8], context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha512>::new(None, shared)
        .expand(context, key.as_mut())
        .map_err(|_| "Cannot derive note key.")?;
    Ok(key)
}

pub fn seal(address: &Address, nonce: Id, slot: u8, note: Note) -> Result<Vec<u8>> {
    let commitment = note::commitment(address.owner, note.rho, note.amount);
    let aad = aad(address.network, nonce, slot, commitment);
    let randomness = Zeroizing::new(entropy::<32>()?);
    let (encapsulation, shared) = address
        .kem
        .encapsulate_deterministic(&B32::from(*randomness));
    let shared = Zeroizing::new(shared);
    let key = envelope_key(shared.as_slice(), &aad)?;
    let aead = Aes256GcmSiv::new_from_slice(key.as_ref()).unwrap();
    let iv = entropy::<12>()?;
    let mut data = Zeroizing::new([0u8; NOTE_LEN]);
    data[..DIGEST_LEN].copy_from_slice(&note::encode(note.rho));
    data[DIGEST_LEN..DIGEST_LEN + 4].copy_from_slice(&note.amount.to_le_bytes());
    data[DIGEST_LEN + 4..].copy_from_slice(&note.receipt);
    let encrypted = aead
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: data.as_ref(),
                aad: &aad,
            },
        )
        .map_err(|_| "Note encryption failed.")?;
    let mut output = Vec::with_capacity(OUTPUT_LEN);
    output.extend(note::encode(commitment));
    output.extend(encapsulation);
    output.extend(iv);
    output.extend(encrypted);
    Ok(output)
}

pub fn open(
    address: &Address,
    key: &DecapsulationKey1024,
    nonce: Id,
    slot: u8,
    output: &[u8],
) -> Option<Note> {
    if output.len() != OUTPUT_LEN {
        return None;
    }
    let commitment = note::decode(&output[..DIGEST_LEN]).ok()?;
    let aad = aad(address.network, nonce, slot, commitment);
    let envelope = &output[DIGEST_LEN..];
    let encapsulation = Ciphertext::<ml_kem::MlKem1024>::try_from(&envelope[..KEM_LEN]).ok()?;
    let shared = Zeroizing::new(key.decapsulate(&encapsulation));
    let derived = envelope_key(shared.as_slice(), &aad).ok()?;
    let aead = Aes256GcmSiv::new_from_slice(derived.as_ref()).ok()?;
    let iv: [u8; 12] = envelope[KEM_LEN..KEM_LEN + 12].try_into().ok()?;
    let data = Zeroizing::new(
        aead.decrypt(
            &Nonce::from(iv),
            Payload {
                msg: &envelope[KEM_LEN + 12..],
                aad: &aad,
            },
        )
        .ok()?,
    );
    let rho = note::decode(&data[..DIGEST_LEN]).ok()?;
    let amount = u32::from_le_bytes(data[DIGEST_LEN..DIGEST_LEN + 4].try_into().ok()?);
    let receipt = data[DIGEST_LEN + 4..].try_into().ok()?;
    (note::commitment(address.owner, rho, amount) == commitment).then_some(Note {
        rho,
        amount,
        receipt,
    })
}

const fn spend_version(kind: u8) -> Option<proof::Version> {
    match kind {
        SPEND => Some(proof::Version::V2),
        SPEND_V3 => Some(proof::Version::V3),
        SPEND_V4 => Some(proof::Version::V4),
        SPEND_V5 => Some(proof::Version::V5),
        _ => None,
    }
}

const fn is_spend_kind(kind: u8) -> bool {
    spend_version(kind).is_some()
}

pub struct Tx<'a> {
    pub kind: u8,
    pub nonce: Id,
    pub root: Digest,
    pub nullifiers: [Digest; 2],
    pub outputs: [Digest; 2],
    pub body: &'a [u8],
    pub authorization: &'a [u8],
}

impl<'a> Tx<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if matches!(bytes.first(), Some(&kind) if kind != SPEND && is_spend_kind(kind)) {
            return Err("Expanded-tree spend requires a versioned ledger.");
        }
        Self::parse_versioned(bytes)
    }

    pub fn parse_versioned(bytes: &'a [u8]) -> Result<Self> {
        let (kind, root, nullifiers, start, body_len) = match (bytes.first(), bytes.len()) {
            (Some(&MINT), n) if n == MINT_BODY + SIGNATURE_LEN => {
                (MINT, EMPTY, [EMPTY; 2], HEADER, MINT_BODY)
            }
            (Some(&kind @ (SPEND | SPEND_V3 | SPEND_V4 | SPEND_V5)), n)
                if (SPEND_BODY + 1..=MAX_TX).contains(&n) =>
            {
                let field = |index: usize| {
                    note::decode(
                        &bytes[HEADER + index * DIGEST_LEN..HEADER + (index + 1) * DIGEST_LEN],
                    )
                };
                (
                    kind,
                    field(0)?,
                    [field(1)?, field(2)?],
                    HEADER + 3 * DIGEST_LEN,
                    SPEND_BODY,
                )
            }
            _ => return Err("Invalid transaction framing."),
        };
        let first = note::decode(&bytes[start..start + DIGEST_LEN])?;
        let second = if is_spend_kind(kind) {
            let offset = start + OUTPUT_LEN;
            note::decode(&bytes[offset..offset + DIGEST_LEN])?
        } else {
            EMPTY
        };
        if first == EMPTY
            || is_spend_kind(kind)
                && (second == EMPTY
                    || first == second
                    || nullifiers[0] == EMPTY
                    || nullifiers[1] == EMPTY
                    || nullifiers[0] == nullifiers[1])
        {
            return Err("Invalid commitments or nullifiers.");
        }
        Ok(Self {
            kind,
            nonce: bytes[1..HEADER].try_into().unwrap(),
            root,
            nullifiers,
            outputs: [first, second],
            body: &bytes[..body_len],
            authorization: &bytes[body_len..],
        })
    }

    pub fn spend_version(&self) -> Option<proof::Version> {
        spend_version(self.kind)
    }

    pub fn is_spend(&self) -> bool {
        is_spend_kind(self.kind)
    }

    pub fn id(&self, network: Id) -> Id {
        hash(&[b"SWIFT-PQ/SHKL/txid/v2", &network, self.body])
    }

    pub fn output(&self, index: usize) -> &[u8] {
        let start = if self.is_spend() {
            HEADER + 3 * DIGEST_LEN
        } else {
            HEADER
        };
        &self.body[start + index * OUTPUT_LEN..start + (index + 1) * OUTPUT_LEN]
    }

    pub fn verify(&self, network: Id, treasury: &[u8]) -> Result<()> {
        if self.kind == MINT {
            use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, Verifier, VerifyingKey};
            let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(treasury)
                .map_err(|_| "Invalid treasury key.")?;
            let public = VerifyingKey::<MlDsa87>::decode(&encoded);
            let signature = Signature::<MlDsa87>::try_from(self.authorization)
                .map_err(|_| "Invalid treasury signature.")?;
            public
                .verify(&mint_message(network, self.body), &signature)
                .map_err(|_| "Invalid treasury signature.")
        } else {
            let version = self.spend_version().ok_or("Unknown spend proof version.")?;
            proof::verify_version(version, &self.statement(network), self.authorization)
        }
    }

    pub fn statement(&self, network: Id) -> Statement {
        statement(network, self.body, self.root, self.nullifiers, self.outputs)
    }
}

pub fn statement(
    network: Id,
    body: &[u8],
    root: Digest,
    nullifiers: [Digest; 2],
    outputs: [Digest; 2],
) -> Statement {
    Statement {
        root,
        nullifiers,
        outputs,
        binding: hash(&[b"SWIFT-PQ/SHKL/proof-binding/v2", &network, body]),
    }
}

pub fn mint_message(network: Id, body: &[u8]) -> Vec<u8> {
    [b"SWIFT-PQ/SHKL/mint/v2".as_slice(), &network, body].concat()
}

pub fn mint(seed: [u8; 32], address: &Address, amount: u32) -> Result<Vec<u8>> {
    use ml_dsa::{MlDsa87, Signature, Signer, SigningKey};
    let seed = Zeroizing::new(seed);
    if !(1..=note::MAX_AMOUNT).contains(&amount) {
        return Err("Invalid issuance amount.");
    }
    let nonce = entropy()?;
    let note = Note {
        rho: note::from_entropy(entropy()?),
        amount,
        receipt: entropy()?,
    };
    let mut body = vec![MINT];
    body.extend(nonce);
    body.extend(seal(address, nonce, 0, note)?);
    let signing = SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::from(*seed));
    let signature: Signature<MlDsa87> = signing.sign(&mint_message(address.network, &body));
    body.extend(signature.encode());
    Ok(body)
}
