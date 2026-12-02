use std::borrow::{Borrow, Cow};
use std::ops::Range;

use p3_air::{Air, AirBuilder, BaseAir, RowWindow, WindowAccess};
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::{
    GOLDILOCKS_POSEIDON2_RC_16_EXTERNAL_FINAL, GOLDILOCKS_POSEIDON2_RC_16_EXTERNAL_INITIAL,
    GOLDILOCKS_POSEIDON2_RC_16_INTERNAL, GenericPoseidon2LinearLayersGoldilocks,
};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_poseidon2_air::{
    Poseidon2Air, Poseidon2Cols, RoundConstants, generate_trace_rows, num_cols,
};
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{Proof, StarkConfig, prove as stark_prove, verify as stark_verify};
use rand::{SeedableRng, rngs::StdRng};

use crate::note::{
    self, DEPTH, DEPTH_V4, DEPTH_V5, Digest, Domain, EMPTY, EXPANDED_DEPTH, F, LIMBS, MAX_DEPTH,
    Path, State, WIDTH,
};
use crate::{Result, entropy};

const ROWS: usize = 256;
const PERM: usize = num_cols::<WIDTH, 7, 1, 4, 22>();
const NODE: usize = PERM;
const SIBLING: usize = NODE + LIMBS;
const DIRECTION: usize = SIBLING + LIMBS;
const REGISTERS: usize = DIRECTION + 1;
const INPUT_LEN: usize = 5 * LIMBS + 2;
const OUTPUT_LEN: usize = 3 * LIMBS + 1;
const RANGE: usize = REGISTERS + 2 * INPUT_LEN + 2 * OUTPUT_LEN;
const INVERSE: usize = RANGE + 4 * 32;
const BINDING: usize = INVERSE + 1;
const TRACE_WIDTH: usize = BINDING + 8;
const PUBLIC_COUNT: usize = 5 * LIMBS + 8;

pub const MAX_PROOF: usize = 1_048_576;

type Layers = GenericPoseidon2LinearLayersGoldilocks;
type PermAir = Poseidon2Air<F, Layers, WIDTH, 7, 1, 4, 22>;
type PermCols<V> = Poseidon2Cols<V, WIDTH, 7, 1, 4, 22>;

const fn input(index: usize, group: usize) -> usize {
    REGISTERS + index * INPUT_LEN + group * LIMBS
}
const fn output(index: usize, group: usize) -> usize {
    REGISTERS + 2 * INPUT_LEN + index * OUTPUT_LEN + group * LIMBS
}
const fn digest_at(start: usize) -> Range<usize> {
    start..start + LIMBS
}

const SELECTORS: usize = 32;
const RANDOM_CODEWORDS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Version {
    V2,
    V3,
    V4,
    V5,
}

impl Version {
    pub const ALL: [Self; 4] = [Self::V2, Self::V3, Self::V4, Self::V5];

    pub fn from_depth(depth: usize) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|version| version.depth() == depth)
    }

    pub const fn minimum_leaves(self) -> usize {
        match self {
            Self::V2 => 0,
            Self::V3 => (1 << DEPTH) + 1,
            Self::V4 => (1 << EXPANDED_DEPTH) + 1,
            Self::V5 => (1 << DEPTH_V4) + 1,
        }
    }
    pub const fn depth(self) -> usize {
        match self {
            Self::V2 => DEPTH,
            Self::V3 => EXPANDED_DEPTH,
            Self::V4 => DEPTH_V4,
            Self::V5 => DEPTH_V5,
        }
    }

    const fn input_cycle(self) -> usize {
        2 * (4 + self.depth())
    }

    const fn output_start(self) -> usize {
        2 * self.input_cycle()
    }

    const fn transcript(self) -> &'static [u8] {
        match self {
            Self::V2 => b"SWIFT-PQ/SHKL/transfer/v2",
            Self::V3 => b"SWIFT-PQ/SHKL/transfer/v3",
            Self::V4 => b"SWIFT-PQ/SHKL/transfer/v4",
            Self::V5 => b"SWIFT-PQ/SHKL/transfer/v5",
        }
    }
}

const _: () = assert!(Version::V5.output_start() + 8 <= ROWS);

fn selectors(version: Version) -> Vec<Vec<F>> {
    let mut columns = vec![vec![F::ZERO; ROWS]; SELECTORS];
    for i in 0..2 {
        let start = i * version.input_cycle();
        for op in 0..4 {
            columns[i * 12 + 2 * op][start + 2 * op] = F::ONE;
            columns[i * 12 + 2 * op + 1][start + 2 * op + 1] = F::ONE;
        }
        let merkle = start + 8;
        for level in 0..version.depth() {
            columns[i * 12 + 8][merkle + 2 * level] = F::ONE;
            if level + 1 < version.depth() {
                columns[i * 12 + 9][merkle + 2 * level + 1] = F::ONE;
            }
        }
        columns[i * 12 + 10][merkle] = F::ONE;
        columns[i * 12 + 11][merkle + 2 * version.depth() - 1] = F::ONE;

        for row in 0..4 {
            columns[24 + i * 4 + row][version.output_start() + 4 * i + row] = F::ONE;
        }
    }
    columns
}

const fn constants() -> RoundConstants<F, WIDTH, 4, 22> {
    RoundConstants::new(
        GOLDILOCKS_POSEIDON2_RC_16_EXTERNAL_INITIAL,
        GOLDILOCKS_POSEIDON2_RC_16_INTERNAL,
        GOLDILOCKS_POSEIDON2_RC_16_EXTERNAL_FINAL,
    )
}

// Present the permutation AIR with its own slice of the application's main trace.
struct PermBuilder<'a, AB: AirBuilder> {
    inner: &'a mut AB,
    row: RowWindow<'a, AB::Var>,
}
impl<'a, AB: AirBuilder> AirBuilder for PermBuilder<'a, AB> {
    type F = AB::F;
    type Expr = AB::Expr;
    type Var = AB::Var;
    type PreprocessedWindow = AB::PreprocessedWindow;
    type MainWindow = RowWindow<'a, AB::Var>;
    type PublicVar = AB::PublicVar;
    type PeriodicVar = AB::PeriodicVar;

    fn main(&self) -> Self::MainWindow {
        self.row.clone()
    }
    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        self.inner.preprocessed()
    }
    fn is_first_row(&self) -> Self::Expr {
        self.inner.is_first_row()
    }
    fn is_last_row(&self) -> Self::Expr {
        self.inner.is_last_row()
    }
    fn is_transition(&self) -> Self::Expr {
        self.inner.is_transition()
    }
    fn assert_zero<I: Into<Self::Expr>>(&mut self, value: I) {
        self.inner.assert_zero(value);
    }
}

struct PaymentAir {
    permutation: PermAir,
    selectors: Vec<Vec<F>>,
}
impl PaymentAir {
    fn new(version: Version) -> Self {
        Self {
            permutation: PermAir::new(constants()),
            selectors: selectors(version),
        }
    }
}
impl BaseAir<F> for PaymentAir {
    fn width(&self) -> usize {
        TRACE_WIDTH
    }
    fn num_public_values(&self) -> usize {
        PUBLIC_COUNT
    }
    fn num_periodic_columns(&self) -> usize {
        SELECTORS
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.selectors)
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..WIDTH)
            .chain(digest_at(NODE))
            .chain(REGISTERS..RANGE)
            .collect()
    }
}

type Expressions<AB> = [<AB as AirBuilder>::Expr; LIMBS];

fn first<AB: AirBuilder<F = F>>(
    b: &mut AB,
    local: &PermCols<AB::Var>,
    left: Expressions<AB>,
    domain: Domain,
) {
    for (value, expected) in local.inputs.iter().zip(left) {
        b.assert_eq(*value, expected);
    }
    b.assert_eq(local.inputs[LIMBS], F::from_u8(domain as u8));
    for &value in &local.inputs[LIMBS + 1..] {
        b.assert_zero(value);
    }
}

fn next<AB: AirBuilder<F = F>>(
    b: &mut AB,
    post: &[AB::Var; WIDTH],
    next_inputs: &[AB::Var],
    right: Expressions<AB>,
    amount: AB::Expr,
) {
    for i in 0..LIMBS {
        b.assert_eq(next_inputs[i], post[i] + right[i].clone());
    }
    b.assert_eq(next_inputs[LIMBS], post[LIMBS] + amount);
    for i in LIMBS + 1..WIDTH {
        b.assert_eq(next_inputs[i], post[i]);
    }
}

fn equal_digest<AB: AirBuilder>(b: &mut AB, left: &[AB::Var], right: &[AB::Var]) {
    for (&left, &right) in left.iter().zip(right) {
        b.assert_eq(left, right);
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for PaymentAir {
    fn eval(&self, b: &mut AB) {
        let rows = b.main();
        let row = rows.current_slice();
        let following = rows.next_slice();
        self.permutation.eval(&mut PermBuilder {
            inner: b,
            row: RowWindow::from_two_rows(&row[..PERM], &following[..PERM]),
        });
        let perms: &PermCols<AB::Var> = row[..PERM].borrow();
        let post = &perms.ending_full_rounds[3].post;
        let period: [AB::PeriodicVar; SELECTORS] = b
            .periodic_values()
            .try_into()
            .unwrap_or_else(|_| unreachable!());
        let public: [AB::PublicVar; PUBLIC_COUNT] = b
            .public_values()
            .try_into()
            .unwrap_or_else(|_| unreachable!());
        let digest =
            |start: usize| -> Expressions<AB> { std::array::from_fn(|i| row[start + i].into()) };
        let nil = || std::array::from_fn(|_| AB::Expr::ZERO);

        equal_digest(
            &mut b.when_transition(),
            &row[REGISTERS..RANGE],
            &following[REGISTERS..RANGE],
        );
        let amounts = [input(0, 5), input(1, 5), output(0, 3), output(1, 3)];
        {
            let mut initial = b.when_first_row();
            for (index, column) in amounts.into_iter().enumerate() {
                let bits = &row[RANGE + 32 * index..RANGE + 32 * (index + 1)];
                let mut amount = AB::Expr::ZERO;
                for (bit, &value) in bits.iter().enumerate() {
                    initial.assert_bool(value);
                    amount += value * F::from_u64(1 << bit);
                }
                initial.assert_eq(row[column], amount);
            }
            initial.assert_eq(
                row[amounts[0]] + row[amounts[1]],
                row[amounts[2]] + row[amounts[3]],
            );
            initial.assert_one(row[amounts[2]] * row[INVERSE]);
            for i in 0..8 {
                initial.assert_eq(row[BINDING + i], public[5 * LIMBS + i].into());
            }
            for i in 0..2 {
                let active = row[input(i, 5) + 1];
                initial.assert_bool(active);
                initial.assert_zero((AB::Expr::ONE - active) * row[amounts[i]]);
            }
        }

        for i in 0..2 {
            let base = input(i, 2);
            let owner = input(i, 3);
            let leaf = input(i, 4);
            let secret = input(i, 0);
            let rho = input(i, 1);
            let amount = input(i, 5);
            let steps = &period[12 * i..12 * (i + 1)];
            for (op, left, right, value, domain) in [
                (0, digest(secret), nil(), AB::Expr::ZERO, Domain::Owner),
                (
                    2,
                    digest(base),
                    digest(rho),
                    AB::Expr::ZERO,
                    Domain::Receive,
                ),
                (
                    4,
                    digest(owner),
                    digest(rho),
                    row[amount].into(),
                    Domain::Note,
                ),
                (
                    6,
                    digest(secret),
                    digest(leaf),
                    AB::Expr::ZERO,
                    Domain::Nullifier,
                ),
            ] {
                let mut gate = b.when::<AB::Expr>(steps[op].into());
                first(&mut gate, perms, left, domain);
                next(&mut gate, post, following, right, value);
            }
            for (op, column) in [(1, base), (3, owner), (5, leaf)] {
                equal_digest(
                    &mut b.when::<AB::Expr>(steps[op].into()),
                    post,
                    &row[digest_at(column)],
                );
            }
            for limb in 0..LIMBS {
                b.when::<AB::Expr>(steps[7].into())
                    .assert_eq(post[limb], public[(i + 1) * LIMBS + limb].into());
            }

            let direction = row[DIRECTION];
            let left = std::array::from_fn(|j| {
                row[NODE + j] + direction * (row[SIBLING + j] - row[NODE + j])
            });
            let right = std::array::from_fn(|j| {
                row[SIBLING + j] + direction * (row[NODE + j] - row[SIBLING + j])
            });
            {
                let mut gate = b.when::<AB::Expr>(steps[8].into());
                gate.assert_bool(direction);
                first(&mut gate, perms, left, Domain::Branch);
                next(&mut gate, post, following, right, AB::Expr::ZERO);
            }
            equal_digest(
                &mut b.when::<AB::Expr>(steps[9].into()),
                post,
                &following[digest_at(NODE)],
            );
            equal_digest(
                &mut b.when::<AB::Expr>(steps[10].into()),
                &row[digest_at(NODE)],
                &row[digest_at(leaf)],
            );
            let active = row[amount + 1];
            for limb in 0..LIMBS {
                b.when::<AB::Expr>(steps[11].into())
                    .assert_zero(active * (post[limb] - public[limb].into()));
            }

            let target = output(i, 0);
            let blind = output(i, 1);
            let owner = output(i, 2);
            let amount = output(i, 3);
            let steps = &period[24 + i * 4..28 + i * 4];
            {
                let mut gate = b.when::<AB::Expr>(steps[0].into());
                first(&mut gate, perms, digest(target), Domain::Receive);
                next(&mut gate, post, following, digest(blind), AB::Expr::ZERO);
            }
            equal_digest(
                &mut b.when::<AB::Expr>(steps[1].into()),
                post,
                &row[digest_at(owner)],
            );
            {
                let mut gate = b.when::<AB::Expr>(steps[2].into());
                first(&mut gate, perms, digest(owner), Domain::Note);
                next(
                    &mut gate,
                    post,
                    following,
                    digest(blind),
                    row[amount].into(),
                );
            }
            for limb in 0..LIMBS {
                b.when::<AB::Expr>(steps[3].into())
                    .assert_eq(post[limb], public[(i + 3) * LIMBS + limb].into());
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Input {
    pub secret: Digest,
    pub rho: Digest,
    pub amount: u32,
    pub path: Option<Path>,
}
#[derive(Clone, Copy)]
pub struct Output {
    pub owner: Digest,
    pub rho: Digest,
    pub amount: u32,
}
impl Output {
    pub fn commitment(self) -> Digest {
        note::commitment(self.owner, self.rho, self.amount)
    }
}
pub struct Statement {
    pub root: Digest,
    pub nullifiers: [Digest; 2],
    pub outputs: [Digest; 2],
    pub binding: [u8; 32],
}
impl Statement {
    fn public_values(&self) -> Vec<F> {
        self.root
            .into_iter()
            .chain(self.nullifiers.concat())
            .chain(self.outputs.concat())
            .chain(
                self.binding
                    .chunks_exact(4)
                    .map(|bytes| F::from_u32(u32::from_le_bytes(bytes.try_into().unwrap()))),
            )
            .collect()
    }
}

fn row_pair(
    states: &mut [State],
    row: usize,
    domain: Domain,
    left: Digest,
    right: Digest,
    amount: u32,
) -> Digest {
    states[row] = note::first_state(domain, left);
    states[row + 1] = note::second_state(note::permute(states[row]), right, amount);
    note::permute(states[row + 1])[..LIMBS].try_into().unwrap()
}

fn trace(
    version: Version,
    inputs: [Input; 2],
    outputs: [Output; 2],
    statement: &Statement,
) -> Result<RowMajorMatrix<F>> {
    let mut states = vec![[F::ZERO; WIDTH]; ROWS];
    let aux_width = TRACE_WIDTH - PERM;
    let mut auxiliary = vec![vec![F::ZERO; aux_width]; ROWS];
    let mut regs = [F::ZERO; RANGE - REGISTERS];
    let mut amounts = [0; 4];

    for i in 0..2 {
        let source = inputs[i];
        let start = i * version.input_cycle();
        let base = row_pair(&mut states, start, Domain::Owner, source.secret, EMPTY, 0);
        let owner = row_pair(&mut states, start + 2, Domain::Receive, base, source.rho, 0);
        let leaf = row_pair(
            &mut states,
            start + 4,
            Domain::Note,
            owner,
            source.rho,
            source.amount,
        );
        let nf = row_pair(
            &mut states,
            start + 6,
            Domain::Nullifier,
            source.secret,
            leaf,
            0,
        );
        if nf != statement.nullifiers[i] || (source.path.is_none() && source.amount != 0) {
            return Err("Input notes do not match the proof statement.");
        }
        for (group, value) in [source.secret, source.rho, base, owner, leaf]
            .into_iter()
            .enumerate()
        {
            regs[digest_at(input(i, group) - REGISTERS)].copy_from_slice(&value);
        }
        regs[input(i, 5) - REGISTERS] = F::from_u32(source.amount);
        regs[input(i, 5) + 1 - REGISTERS] = F::from_bool(source.path.is_some());
        amounts[i] = source.amount;
        let mut node = leaf;
        for (level, (sibling, direction)) in source
            .path
            .unwrap_or([(EMPTY, false); MAX_DEPTH])
            .into_iter()
            .take(version.depth())
            .enumerate()
        {
            let row = start + 8 + 2 * level;
            auxiliary[row][digest_at(NODE - PERM)].copy_from_slice(&node);
            auxiliary[row][digest_at(SIBLING - PERM)].copy_from_slice(&sibling);
            auxiliary[row][DIRECTION - PERM] = F::from_bool(direction);
            let (left, right) = if direction {
                (sibling, node)
            } else {
                (node, sibling)
            };
            node = row_pair(&mut states, row, Domain::Branch, left, right, 0);
        }
        if source.path.is_some() && node != statement.root {
            return Err("Input note is absent from the anchor.");
        }

        let out = outputs[i];
        let row = version.output_start() + 4 * i;
        let owner = row_pair(&mut states, row, Domain::Receive, out.owner, out.rho, 0);
        let leaf = row_pair(
            &mut states,
            row + 2,
            Domain::Note,
            owner,
            out.rho,
            out.amount,
        );
        if leaf != statement.outputs[i] {
            return Err("Output notes do not match the proof statement.");
        }
        for (group, value) in [out.owner, out.rho, owner].into_iter().enumerate() {
            regs[digest_at(output(i, group) - REGISTERS)].copy_from_slice(&value);
        }
        regs[output(i, 3) - REGISTERS] = F::from_u32(out.amount);
        amounts[i + 2] = out.amount;
    }
    for aux in &mut auxiliary {
        aux[REGISTERS - PERM..RANGE - PERM].copy_from_slice(&regs);
    }
    for (i, value) in amounts.into_iter().enumerate() {
        for bit in 0..32 {
            auxiliary[0][RANGE - PERM + 32 * i + bit] = F::from_bool(value & (1 << bit) != 0);
        }
    }
    auxiliary[0][INVERSE - PERM] = F::from_u32(amounts[2]).try_inverse().unwrap_or(F::ZERO);
    auxiliary[0][BINDING - PERM..].copy_from_slice(&statement.public_values()[5 * LIMBS..]);
    let trace = generate_trace_rows::<F, Layers, WIDTH, 7, 1, 4, 22>(states, &constants(), 0);
    let mut values = Vec::with_capacity(ROWS * TRACE_WIDTH);
    for (row, aux) in auxiliary.into_iter().enumerate() {
        values.extend(trace.row_slice(row).unwrap().iter().copied());
        values.extend(aux);
    }
    Ok(RowMajorMatrix::new(values, TRACE_WIDTH))
}

type Challenge = BinomialExtensionField<F, 5>;
type Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type Mmcs = MerkleTreeHidingMmcs<
    F,
    u64,
    SerializingHasher<Hash>,
    CompressionFunctionFromHasher<Hash, 2, 4>,
    StdRng,
    2,
    4,
    4,
>;
type Ext = ExtensionMmcs<F, Challenge, Mmcs>;
type Pcs = HidingFriPcs<F, Radix2DitParallel<F>, Mmcs, Ext, StdRng>;
type Challenger = SerializingChallenger64<F, HashChallenger<u8, Keccak256Hash, 32>>;
type Config = StarkConfig<Pcs, Challenge, Challenger>;

fn fri_parameters<M>(version: Version, mmcs: M) -> FriParameters<M> {
    FriParameters {
        log_blowup: 3,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: match version {
            Version::V2 => 64,
            Version::V3 | Version::V4 | Version::V5 => 96,
        },
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs,
    }
}

fn config(version: Version, salt_seed: [u8; 32], mask_seed: [u8; 32]) -> Config {
    let hash = Hash::new(KeccakF {});
    let mmcs = Mmcs::new(
        SerializingHasher::new(hash),
        CompressionFunctionFromHasher::new(hash),
        0,
        StdRng::from_seed(salt_seed),
    );
    let fri = fri_parameters(version, Ext::new(mmcs.clone()));
    let pcs = Pcs::new(
        Radix2DitParallel::default(),
        mmcs,
        fri,
        RANDOM_CODEWORDS,
        StdRng::from_seed(mask_seed),
    );
    let challenger = Challenger::from_hasher(version.transcript().to_vec(), Keccak256Hash {});
    Config::new(pcs, challenger)
}

pub fn prove(statement: &Statement, inputs: [Input; 2], outputs: [Output; 2]) -> Result<Vec<u8>> {
    prove_version(Version::V2, statement, inputs, outputs)
}

pub fn prove_version(
    version: Version,
    statement: &Statement,
    inputs: [Input; 2],
    outputs: [Output; 2],
) -> Result<Vec<u8>> {
    let total_in = inputs
        .iter()
        .map(|input| u64::from(input.amount))
        .sum::<u64>();
    let total_out = outputs
        .iter()
        .map(|output| u64::from(output.amount))
        .sum::<u64>();
    if outputs[0].amount == 0 || total_in != total_out {
        return Err("The transaction does not conserve value.");
    }
    let trace = trace(version, inputs, outputs, statement)?;
    let proof = stark_prove(
        &config(version, entropy()?, entropy()?),
        &PaymentAir::new(version),
        trace,
        &statement.public_values(),
    )
    .map_err(|_| "STARK proof generation failed.")?;
    let encoded = postcard::to_allocvec(&proof).map_err(|_| "STARK encoding failed.")?;
    if encoded.len() > MAX_PROOF {
        return Err("STARK proof exceeds the wire limit.");
    }
    Ok(encoded)
}

pub fn verify(statement: &Statement, bytes: &[u8]) -> Result<()> {
    verify_version(Version::V2, statement, bytes)
}

pub fn verify_version(version: Version, statement: &Statement, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_PROOF {
        return Err("Invalid STARK proof length.");
    }
    let (proof, rest) =
        postcard::take_from_bytes::<Proof<Config>>(bytes).map_err(|_| "Invalid STARK encoding.")?;
    if !rest.is_empty() || proof.degree_bits != ROWS.ilog2() as usize + 1 {
        return Err("Invalid STARK shape.");
    }
    stark_verify(
        &config(version, [0; 32], [0; 32]),
        &PaymentAir::new(version),
        &proof,
        &statement.public_values(),
    )
    .map_err(|_| "Invalid STARK proof.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::{check_all_constraints, symbolic::AirLayout};

    use p3_uni_stark::{OpeningShape, ProvenSecurity, StarkGenericConfig, StarkSecurityParams};

    #[test]
    fn report_classical_fri_soundness() {
        // Report the backend's round-by-round classical bound, excluding proof
        // privacy, quantum soundness, and application protocol composition.

        for version in Version::ALL {
            let fri = fri_parameters(version, ());
            let cfg = config(version, [0; 32], [0; 32]);
            let air = PaymentAir::new(version);
            let domain = <Pcs as p3_commit::Pcs<Challenge, Challenger>>::natural_domain_for_degree(
                cfg.pcs(),
                ROWS,
            );
            let shape = StarkSecurityParams::from_air::<F, Challenge, _>(
                fri.security_regime(),
                &air,
                AirLayout {
                    main_width: air.width(),
                    num_public_values: air.num_public_values(),
                    num_periodic_columns: air.num_periodic_columns(),
                    ..Default::default()
                },
                domain,
                319, // Conservative floor of log2 of the degree-five Goldilocks extension.
                128, // Generic classical collision resistance of the 256-bit Keccak commitment.
                2,
                OpeningShape::hiding(RANDOM_CODEWORDS),
                fri.grinding_sites(),
            );
            let bits = ROWS.ilog2() as usize + cfg.is_zk();
            let report = ProvenSecurity::compute_from_proof(bits, &shape);
            eprintln!("{version:?} classical FRI soundness model: {report:?}");
            assert!(report.security_bits() > 0);
        }
    }

    #[test]
    fn air_enforces_amount_and_membership_independently_of_prover_checks() {
        for version in Version::ALL {
            let mut tree = note::Tree::with_depth(version.depth()).unwrap();
            let amounts = [u32::MAX, 9];
            let mut nullifiers = [EMPTY; 2];
            let input_specs: [(Digest, Digest, usize); 2] = std::array::from_fn(|i| {
                let secret = note::from_entropy([1 + i as u8; 48]);
                let rho = note::from_entropy([4 + i as u8; 48]);
                let leaf = note::commitment(note::owner(secret), rho, amounts[i]);
                let position = tree.append(leaf).unwrap();
                nullifiers[i] = note::nullifier(secret, leaf);
                (secret, rho, position)
            });
            let inputs = std::array::from_fn(|i| {
                let (secret, rho, pos) = input_specs[i];
                Input {
                    secret,
                    rho,
                    amount: amounts[i],
                    path: Some(tree.path(pos).unwrap()),
                }
            });
            let mut outputs = [
                Output {
                    owner: note::from_entropy([7; 48]),
                    rho: note::from_entropy([8; 48]),
                    amount: u32::MAX,
                },
                Output {
                    owner: note::from_entropy([9; 48]),
                    rho: note::from_entropy([10; 48]),
                    amount: 9,
                },
            ];
            let mut statement = Statement {
                root: tree.root(),
                nullifiers,
                outputs: outputs.map(Output::commitment),
                binding: [11; 32],
            };
            let air = PaymentAir::new(version);
            let valid = trace(version, inputs, outputs, &statement).unwrap();
            let checks = |trace, statement: &Statement| {
                check_all_constraints(&air, trace, &statement.public_values(), None)
            };
            assert!(checks(&valid, &statement).is_ok());
            let mut invalid_bits = valid.clone();
            invalid_bits.values[RANGE] = F::TWO;
            assert!(!checks(&invalid_bits, &statement).is_ok());

            statement.root[0] += F::ONE;
            assert!(!checks(&valid, &statement).is_ok());
            statement.root = tree.root();
            statement.nullifiers[1][0] += F::ONE;
            assert!(!checks(&valid, &statement).is_ok());
            statement.nullifiers = nullifiers;

            outputs[1].amount += 1;
            statement.outputs = outputs.map(Output::commitment);
            let unequal_totals = trace(version, inputs, outputs, &statement).unwrap();
            let report = checks(&unequal_totals, &statement);
            assert_eq!(report.failures.len(), 1);
            assert!(prove_version(version, &statement, inputs, outputs).is_err());

            outputs[0].amount = 0;
            let inputs = [
                Input {
                    amount: 0,
                    path: None,
                    ..inputs[0]
                },
                inputs[1],
            ];
            outputs[1].amount = 9;
            let dummy = note::commitment(note::owner(inputs[0].secret), inputs[0].rho, 0);
            statement.nullifiers[0] = note::nullifier(inputs[0].secret, dummy);
            statement.outputs = outputs.map(Output::commitment);
            let zero_payment = trace(version, inputs, outputs, &statement).unwrap();
            assert_eq!(checks(&zero_payment, &statement).failures.len(), 1);
        }
    }
}
