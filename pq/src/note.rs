use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::default_goldilocks_poseidon2_16;
use p3_symmetric::Permutation;

use crate::Result;

pub use p3_goldilocks::Goldilocks as F;
pub const LIMBS: usize = 6;
pub const DIGEST_LEN: usize = LIMBS * 8;
pub const WIDTH: usize = 16;
pub const DEPTH: usize = 16;
pub const CAPACITY: usize = 1 << DEPTH;
pub const EXPANDED_DEPTH: usize = 20;
pub const EXPANDED_CAPACITY: usize = 1 << EXPANDED_DEPTH;
pub const DEPTH_V4: usize = 24;
pub const DEPTH_V5: usize = 28;
pub const MAX_DEPTH: usize = DEPTH_V5;
pub const MAX_CAPACITY: usize = 1 << MAX_DEPTH;
const DEPTH_STAGES: [usize; 4] = [DEPTH, EXPANDED_DEPTH, DEPTH_V4, DEPTH_V5];
pub const MAX_AMOUNT: u32 = 1_000_000_000;
pub type Digest = [F; LIMBS];
pub type State = [F; WIDTH];
pub type Path = [(Digest, bool); MAX_DEPTH];
pub const EMPTY: Digest = [F::ZERO; LIMBS];

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Domain {
    Owner = 1,
    Receive = 2,
    Note = 3,
    Nullifier = 4,
    Branch = 5,
}

pub fn encode(value: Digest) -> [u8; DIGEST_LEN] {
    let mut bytes = [0; DIGEST_LEN];
    for (chunk, limb) in bytes.chunks_exact_mut(8).zip(value) {
        chunk.copy_from_slice(&limb.as_canonical_u64().to_le_bytes());
    }
    bytes
}

pub fn decode(bytes: &[u8]) -> Result<Digest> {
    if bytes.len() != DIGEST_LEN {
        return Err("Invalid commitment length.");
    }
    let mut out = EMPTY;
    for (limb, chunk) in out.iter_mut().zip(bytes.chunks_exact(8)) {
        let value = u64::from_le_bytes(chunk.try_into().unwrap());
        if value >= F::ORDER_U64 {
            return Err("Non-canonical commitment.");
        }
        *limb = F::new(value);
    }
    Ok(out)
}

pub fn from_entropy(bytes: [u8; DIGEST_LEN]) -> Digest {
    std::array::from_fn(|i| F::new(u64::from_le_bytes(bytes[i * 8..][..8].try_into().unwrap())))
}

pub fn first_state(domain: Domain, left: Digest) -> State {
    let mut state = [F::ZERO; WIDTH];
    state[..LIMBS].copy_from_slice(&left);
    state[LIMBS] = F::from_u8(domain as u8);
    state
}

pub fn second_state(mut state: State, right: Digest, amount: u32) -> State {
    for (limb, value) in state.iter_mut().zip(right) {
        *limb += value;
    }
    state[LIMBS] += F::from_u32(amount);
    state
}

pub fn permute(state: State) -> State {
    default_goldilocks_poseidon2_16().permute(state)
}

pub fn hash(domain: Domain, left: Digest, right: Digest, amount: u32) -> Digest {
    let state = permute(first_state(domain, left));
    permute(second_state(state, right, amount))[..LIMBS]
        .try_into()
        .unwrap()
}

pub fn owner(secret: Digest) -> Digest {
    hash(Domain::Owner, secret, EMPTY, 0)
}
pub fn receive(base: Digest, rho: Digest) -> Digest {
    hash(Domain::Receive, base, rho, 0)
}
pub fn commitment(base: Digest, rho: Digest, amount: u32) -> Digest {
    hash(Domain::Note, receive(base, rho), rho, amount)
}
pub fn nullifier(secret: Digest, leaf: Digest) -> Digest {
    hash(Domain::Nullifier, secret, leaf, 0)
}
pub fn branch(left: Digest, right: Digest) -> Digest {
    hash(Domain::Branch, left, right, 0)
}

pub fn empty_nodes() -> [Digest; DEPTH + 1] {
    let mut result = [EMPTY; DEPTH + 1];
    for i in 0..DEPTH {
        result[i + 1] = branch(result[i], result[i]);
    }
    result
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Tree {
    depth: usize,
    levels: [Vec<Digest>; MAX_DEPTH + 1],
    empty: [Digest; MAX_DEPTH + 1],
}

pub(crate) struct TreeCheckpoint {
    depth: usize,
    leaves: usize,
    fringe: [Option<Digest>; MAX_DEPTH + 1],
}

impl Default for Tree {
    fn default() -> Self {
        Self::with_depth(DEPTH).expect("legacy depth is supported")
    }
}

impl Tree {
    pub(crate) fn checkpoint(&self) -> TreeCheckpoint {
        // Append can replace only the last preexisting node at each level.
        TreeCheckpoint {
            depth: self.depth,
            leaves: self.len(),
            fringe: std::array::from_fn(|level| self.levels[level].last().copied()),
        }
    }

    pub(crate) fn appended_since(&self, checkpoint: &TreeCheckpoint) -> &[Digest] {
        &self.levels[0][checkpoint.leaves..]
    }

    pub(crate) fn rollback(&mut self, checkpoint: TreeCheckpoint) {
        for (level, nodes) in self.levels.iter_mut().enumerate() {
            if let Some(last) = checkpoint.fringe[level] {
                nodes.truncate(checkpoint.leaves.div_ceil(1 << level));
                *nodes.last_mut().unwrap() = last;
            } else {
                nodes.clear();
            }
        }
        self.depth = checkpoint.depth;
    }

    pub(crate) fn valid_snapshot(&self) -> bool {
        let Ok(canonical) = Self::with_depth(self.depth) else {
            return false;
        };
        let leaves = self.len();
        leaves <= self.capacity()
            && self.empty == canonical.empty
            && self.levels.iter().enumerate().all(|(level, nodes)| {
                let expected = if level <= self.depth {
                    leaves.div_ceil(1 << level)
                } else {
                    0
                };
                nodes.len() == expected
            })
    }

    pub fn with_depth(depth: usize) -> Result<Self> {
        if !DEPTH_STAGES.contains(&depth) {
            return Err("Unsupported commitment tree depth.");
        }
        let mut empty = [EMPTY; MAX_DEPTH + 1];
        empty[..=DEPTH].copy_from_slice(&empty_nodes());
        for level in DEPTH..MAX_DEPTH {
            empty[level + 1] = branch(empty[level], empty[level]);
        }
        Ok(Self {
            depth,
            levels: Default::default(),
            empty,
        })
    }

    pub fn expand(&mut self) -> Result<()> {
        let depth = DEPTH_STAGES
            .into_iter()
            .find(|&stage| stage > self.depth)
            .ok_or("Commitment tree already uses the maximum supported depth.")?;
        if !self.is_empty() {
            for level in self.depth..depth {
                let root = branch(self.at(level, 0), self.empty[level]);
                self.levels[level + 1].push(root);
            }
        }
        self.depth = depth;
        Ok(())
    }
    pub fn depth(&self) -> usize {
        self.depth
    }
    pub fn capacity(&self) -> usize {
        1 << self.depth
    }
    pub fn len(&self) -> usize {
        self.levels[0].len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn root(&self) -> Digest {
        self.at(self.depth, 0)
    }
    pub fn root_at_depth(&self, depth: usize) -> Option<Digest> {
        (DEPTH_STAGES.contains(&depth) && depth <= self.depth && self.len() <= 1 << depth)
            .then(|| self.at(depth, 0))
    }
    fn at(&self, level: usize, index: usize) -> Digest {
        self.levels[level]
            .get(index)
            .copied()
            .unwrap_or(self.empty[level])
    }

    pub fn append(&mut self, leaf: Digest) -> Result<usize> {
        let position = self.len();
        if position >= self.capacity() || leaf == EMPTY {
            return Err("Commitment tree is full or the leaf is empty.");
        }
        let mut index = position;
        self.levels[0].push(leaf);
        for level in 0..self.depth {
            let left = index & !1;
            let parent = branch(self.at(level, left), self.at(level, left + 1));
            index >>= 1;
            let nodes = &mut self.levels[level + 1];
            if index == nodes.len() {
                nodes.push(parent);
            } else {
                nodes[index] = parent;
            }
        }
        Ok(position)
    }

    pub fn path(&self, mut index: usize) -> Result<Path> {
        if index >= self.len() {
            return Err("Unknown note position.");
        }
        Ok(std::array::from_fn(|level| {
            if level >= self.depth {
                return (self.empty[level], false);
            }
            let step = (self.at(level, index ^ 1), index & 1 == 1);
            index >>= 1;
            step
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_checkpoint_restores_tree_fringe_after_promotion() {
        let mut tree = Tree::default();
        for value in 1..=5 {
            tree.append(from_entropy([value; DIGEST_LEN])).unwrap();
        }
        let checkpoint = tree.checkpoint();
        let root = tree.root();
        let paths: Vec<_> = (0..tree.len()).map(|i| tree.path(i).unwrap()).collect();
        tree.append(from_entropy([6; DIGEST_LEN])).unwrap();
        tree.expand().unwrap();
        tree.append(from_entropy([7; DIGEST_LEN])).unwrap();
        assert_eq!(tree.appended_since(&checkpoint).len(), 2);
        tree.rollback(checkpoint);
        assert_eq!(tree.depth(), DEPTH);
        assert_eq!(tree.root(), root);
        assert_eq!(tree.len(), paths.len());
        for (i, path) in paths.iter().enumerate() {
            assert_eq!(tree.path(i).unwrap(), *path);
        }
    }
}
