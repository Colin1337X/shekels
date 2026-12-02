use swift_pq::{
    note,
    proof::{self, Input, Output, Statement},
};

#[test]
fn hiding_stark_binds_membership_conservation_and_ciphertext_digest() {
    let secret = note::from_entropy([1; 48]);
    let rho = note::from_entropy([2; 48]);
    let owner = note::owner(secret);
    let leaf = note::commitment(owner, rho, 90);
    let dummy_secret = note::from_entropy([3; 48]);
    let dummy_rho = note::from_entropy([4; 48]);
    let dummy = note::commitment(note::owner(dummy_secret), dummy_rho, 0);
    let mut tree = note::Tree::default();
    tree.append(note::from_entropy([5; 48])).unwrap();
    let pos = tree.append(leaf).unwrap();
    let inputs = [
        Input {
            secret,
            rho,
            amount: 90,
            path: Some(tree.path(pos).unwrap()),
        },
        Input {
            secret: dummy_secret,
            rho: dummy_rho,
            amount: 0,
            path: None,
        },
    ];
    let outputs = [
        Output {
            owner: note::from_entropy([6; 48]),
            rho: note::from_entropy([7; 48]),
            amount: 13,
        },
        Output {
            owner,
            rho: note::from_entropy([8; 48]),
            amount: 77,
        },
    ];
    let mut statement = Statement {
        root: tree.root(),
        nullifiers: [
            note::nullifier(secret, leaf),
            note::nullifier(dummy_secret, dummy),
        ],
        outputs: outputs.map(Output::commitment),
        binding: [9; 32],
    };
    let first = proof::prove(&statement, inputs, outputs).unwrap();
    let second = proof::prove(&statement, inputs, outputs).unwrap();
    assert_ne!(first, second);
    proof::verify(&statement, &first).unwrap();
    proof::verify(&statement, &second).unwrap();
    statement.binding[0] ^= 1;
    assert!(proof::verify(&statement, &first).is_err());
    statement.binding[0] ^= 1;
    statement.root = note::EMPTY;
    assert!(proof::verify(&statement, &first).is_err());
    assert!(proof::prove(&statement, inputs, outputs).is_err());
    eprintln!("STARK bytes: {}", first.len());
}

#[test]
fn staged_tree_expansion_preserves_prior_roots_and_matches_independent_replay() {
    for count in [0, 1, 5, 16, 65] {
        let mut tree = note::Tree::default();
        assert_eq!(tree.capacity(), note::CAPACITY);
        let leaf = |index: u8| note::from_entropy([index; note::DIGEST_LEN]);
        for i in 1..=count {
            tree.append(leaf(i)).unwrap();
        }

        for version in [proof::Version::V3, proof::Version::V4, proof::Version::V5] {
            let prev_depth = tree.depth();
            let prev_root = tree.root();
            tree.expand().unwrap();
            assert_eq!(tree.depth(), version.depth());
            assert_eq!(tree.root_at_depth(prev_depth), Some(prev_root));

            let mut replay = note::Tree::with_depth(version.depth()).unwrap();
            for i in 1..=count {
                replay.append(leaf(i)).unwrap();
            }
            assert_eq!(tree.root(), replay.root());

            let added = leaf(99);
            let mut continued = tree.clone();
            let pos = continued.append(added).unwrap();
            assert_eq!(replay.append(added), Ok(pos));
            assert_eq!(continued.root(), replay.root());
            assert_eq!(continued.path(pos), replay.path(pos));
        }
        assert_eq!(tree.capacity(), note::MAX_CAPACITY);
        assert!(tree.expand().is_err());
    }
}

#[test]
fn spend_versions_preserve_exact_activation_boundaries() {
    assert_eq!(proof::Version::V2.minimum_leaves(), 0);
    for (prior, promoted) in proof::Version::ALL
        .into_iter()
        .zip(proof::Version::ALL.into_iter().skip(1))
    {
        let last_legacy = 1 << prior.depth();
        assert!(last_legacy < promoted.minimum_leaves());
        assert_eq!(last_legacy + 1, promoted.minimum_leaves());
        assert_eq!(proof::Version::from_depth(prior.depth()), Some(prior));
        assert_eq!(proof::Version::from_depth(promoted.depth()), Some(promoted));
    }
    assert_eq!(proof::Version::from_depth(note::MAX_DEPTH + 1), None);
}
#[test]
fn expanded_spend_requires_a_versioned_parser_and_proof() {
    use ml_kem::{DecapsulationKey1024, Seed};
    use swift_pq::wire::{self, Address, Note, Tx};

    let network = [12; 32];
    let nonce = [13; 32];
    let secret = note::from_entropy([14; 48]);
    let rho = note::from_entropy([15; 48]);
    let owner = note::owner(secret);
    let leaf = note::commitment(owner, rho, 32);
    let mut tree = note::Tree::default();
    let pos = tree.append(leaf).unwrap();
    let receiver = DecapsulationKey1024::from_seed(Seed::from([16; 64]));
    let address = Address {
        network,
        owner,
        kem: receiver.encapsulation_key().clone(),
    };
    let dummy_secret = note::from_entropy([17; 48]);
    let dummy_rho = note::from_entropy([18; 48]);
    let dummy = note::commitment(note::owner(dummy_secret), dummy_rho, 0);
    let notes = [
        Note {
            rho: note::from_entropy([19; 48]),
            amount: 21,
            receipt: [20; 32],
        },
        Note {
            rho: note::from_entropy([21; 48]),
            amount: 11,
            receipt: [22; 32],
        },
    ];
    let outputs = notes.map(|note| Output {
        owner,
        rho: note.rho,
        amount: note.amount,
    });
    let nullifiers = [
        note::nullifier(secret, leaf),
        note::nullifier(dummy_secret, dummy),
    ];
    for version in [proof::Version::V3, proof::Version::V4, proof::Version::V5] {
        tree.expand().unwrap();
        let inputs = [
            Input {
                secret,
                rho,
                amount: 32,
                path: Some(tree.path(pos).unwrap()),
            },
            Input {
                secret: dummy_secret,
                rho: dummy_rho,
                amount: 0,
                path: None,
            },
        ];
        let mut packet = vec![wire::spend_kind(version)];
        packet.extend(nonce);
        packet.extend(note::encode(tree.root()));
        for nullifier in nullifiers {
            packet.extend(note::encode(nullifier));
        }
        for (index, note) in notes.into_iter().enumerate() {
            packet.extend(wire::seal(&address, nonce, index as u8, note).unwrap());
        }
        let statement = wire::statement(
            network,
            &packet,
            tree.root(),
            nullifiers,
            outputs.map(Output::commitment),
        );
        let proof = proof::prove_version(version, &statement, inputs, outputs).unwrap();
        for other in proof::Version::ALL
            .into_iter()
            .filter(|&other| other != version)
        {
            assert!(proof::verify_version(other, &statement, &proof).is_err());
        }
        packet.extend(proof);

        assert!(Tx::parse(&packet).is_err());
        let tx = Tx::parse_versioned(&packet).unwrap();
        assert_eq!(tx.spend_version(), Some(version));
        tx.verify(network, &[]).unwrap();
        assert!(tx.verify([23; 32], &[]).is_err());
        let received = wire::open(&address, &receiver, tx.nonce, 0, tx.output(0)).unwrap();
        assert_eq!(received.amount, 21);
        assert_eq!(received.receipt, notes[0].receipt);
    }
}
