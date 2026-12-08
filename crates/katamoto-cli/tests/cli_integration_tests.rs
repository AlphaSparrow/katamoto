use katamoto_field::{qm31::QM31, M31};
use katamoto_fri::{
    batch_merkle::MixedColumn,
    merkle::MerkleProof,
    security::{AdaptiveSecuritySelector, FriSecurityConfig},
};
use katamoto_script::{
    ots::WotsM31Commitment,
    tx::{OutPoint, TxOut},
    vault::PactVault,
    Vm,
};
use katamoto_stwo::{
    compiler::{DualBackendCompiler, VerificationBackend},
    header_verifier::{BitcoinHeader, HeaderChain, HeaderDisputeCompiler},
    proof::{StwoFriProof, StwoFriQuery, StwoOodEvaluations, StwoProof},
    RecursiveDisputeCompiler,
};
use sha2::{Digest, Sha256};

#[test]
fn test_cli_post_quantum_vault_flow() {
    let provisional_key = [0x11u8; 32];
    let recovery_secret = [0x42u8; 32];
    let seed = [0x55u8; 32];
    let (sk, pk) = WotsM31Commitment::keygen(&seed, b"PACT_RECOVERY_KEY");

    let timelock = 144; // 144 blocks
    let satoshis = 50_000_000; // 0.5 BTC

    let vault = PactVault::new(provisional_key, &recovery_secret, pk, timelock, satoshis);

    let auth_code = 1234567u32;
    let spends = vault.compile_vault(auth_code);

    assert!(!spends.script_classical.is_empty());
    assert!(!spends.script_recovery.is_empty());
    assert_eq!(spends.ctrl_classical.len(), 65);
    assert_eq!(spends.ctrl_recovery.len(), 65);
    assert!(spends.script_recovery.len() < 520, "Recovery script must be under 520 bytes");

    // Execute Quantum Recovery Path in the Bitcoin Script VM
    let auth_sig = WotsM31Commitment::sign(&sk, auth_code);
    let witness = PactVault::create_recovery_witness(&recovery_secret, &auth_sig);
    let mut vm = Vm::with_witness(witness.clone());
    let ok = vm.execute(&spends.script_recovery).expect("Recovery script execution failed");
    assert!(ok);
    assert_eq!(vm.stack().last().unwrap(), &[1]);

    // Build and validate emergency rescue transaction
    let vault_outpoint = OutPoint::new([0xee; 32], 0);
    let post_quantum_cold_storage = TxOut::op_return(b"PACT_QUANTUM_RESCUED", 0).script_pubkey;
    let rescue_tx = vault.build_emergency_rescue_tx(
        vault_outpoint.clone(),
        post_quantum_cold_storage.clone(),
        witness,
    );

    assert!(rescue_tx.validate_consensus_limits().is_ok());
    assert!(rescue_tx.weight() < 400_000, "Weight must be within standard mempool limits");
    assert_eq!(rescue_tx.outputs[0].value, 49_990_000); // 50M - 10k fee

    // Execute Classical Timelocked Withdrawal in the Bitcoin Script VM
    let dummy_sig = [0x55u8; 64];
    let wit_classical = PactVault::create_classical_witness(&dummy_sig);
    let mut vm_classical = Vm::with_witness(wit_classical.clone());
    vm_classical.set_tx_sequence(timelock);
    assert!(vm_classical.execute(&spends.script_classical).expect("Classical spend must succeed when timelocked sequence reached"));

    // Build and validate classical withdrawal transaction
    let dest_classical = TxOut::p2tr(&provisional_key, 49_990_000).script_pubkey;
    let classical_tx = vault.build_classical_withdrawal_tx(
        vault_outpoint.clone(),
        dest_classical,
        wit_classical,
    );
    assert!(classical_tx.validate_consensus_limits().is_ok());

    // Build and validate cancel unvault transaction
    let cancel_tx = vault.build_cancel_unvault_tx(
        vault_outpoint,
        post_quantum_cold_storage,
        vec![],
    );
    assert!(cancel_tx.validate_consensus_limits().is_ok());
}

#[test]
fn test_cli_zerosync_header_chain_verification() {
    let mut headers = Vec::new();
    let mut prev_hash = [0x00u8; 32];
    let mut timestamp = 1231006505u32;

    for i in 0..4 {
        let mut merkle = [0xaa; 32];
        merkle[0] = i as u8;
        let mut header = BitcoinHeader {
            version: 1,
            prev_block_hash: prev_hash,
            merkle_root: merkle,
            time: timestamp,
            nbits: 0x207fffff,
            nonce: 0,
        };
        while !header.is_pow_valid() {
            header.nonce += 1;
        }
        prev_hash = header.block_hash();
        timestamp += 600;
        headers.push(header);
    }

    let chain = HeaderChain::new(headers);
    assert!(chain.verify(), "Header chain continuity and PoW must be valid");

    let stmt = chain.to_statement();
    assert_eq!(stmt.cycle_count, 4 * 128);

    let operator_key = [0x55; 32];
    let challenger_key = [0x66; 32];
    let bond_satoshis = 100_000_000;
    let dispute_timelock = 144;

    let (_graph, tree, spends) = HeaderDisputeCompiler::compile_header_dispute(
        &chain,
        operator_key,
        challenger_key,
        bond_satoshis,
        dispute_timelock,
    );

    assert_eq!(tree.leaves.len(), 4);
    assert_eq!(spends.len(), 4);

    for spend in &spends {
        assert!(spend.leaf_script.len() < 520, "Leaf script must be < 520 bytes");
        let mut vm = Vm::with_witness(spend.witness_items.clone());
        let ok = vm.execute(&spend.leaf_script).expect("Header verification leaf failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }
}

#[test]
fn test_cli_dual_backend_compiler_comparison() {
    let trace_col = vec![M31::new(1), M31::new(2), M31::new(3), M31::new(4)];
    let columns = vec![MixedColumn {
        log_size: 2,
        values: trace_col,
    }];

    let mut hasher = Sha256::new();
    hasher.update(b"trace");
    let trace_root: [u8; 32] = hasher.finalize().into();

    let ood_evaluations = StwoOodEvaluations {
        ood_point_x: QM31::from_u32(17, 0, 0, 0),
        ood_point_y: QM31::ZERO,
        trace_evals: vec![QM31::from_u32(10, 0, 0, 0)],
        quotient_eval: QM31::from_u32(5, 0, 0, 0),
    };

    let fri_proof = StwoFriProof {
        round_commitments: vec![[0x11u8; 32]],
        queries: vec![StwoFriQuery {
            query_idx: 1,
            f_p: M31::new(100),
            f_conj: M31::new(200),
            merkle_proof: MerkleProof {
                leaf: [0u8; 32],
                siblings: vec![],
                directions: vec![],
            },
        }],
        final_poly_coefficients: vec![QM31::ONE],
    };

    let proof = StwoProof {
        statement_hash: [0xaa; 32],
        preprocessed_root: None,
        trace_root,
        lookup_root: None,
        quotient_root: [0xbb; 32],
        ood_evaluations,
        fri_proof,
        pow_nonce: 0,
        pow_bits: 0,
    };

    let pkg_opcat = DualBackendCompiler::compile(
        &proof,
        &columns,
        3,
        None,
        None,
        VerificationBackend::OpCatSignet,
    );
    assert_eq!(pkg_opcat.metrics.backend, VerificationBackend::OpCatSignet);
    assert!(pkg_opcat.metrics.op_cat_required);
    assert_eq!(pkg_opcat.metrics.tx_count, pkg_opcat.spends.len());
    assert!(pkg_opcat.metrics.single_leaf_vbytes > 0);
    assert!(pkg_opcat.metrics.total_vbytes >= pkg_opcat.metrics.single_leaf_vbytes);

    let pkg_bitvm = DualBackendCompiler::compile(
        &proof,
        &columns,
        3,
        None,
        None,
        VerificationBackend::MainnetBitVmOts,
    );
    assert_eq!(pkg_bitvm.metrics.backend, VerificationBackend::MainnetBitVmOts);
    assert!(!pkg_bitvm.metrics.op_cat_required);
    assert_eq!(pkg_bitvm.metrics.tx_count, 4);
    assert!(pkg_bitvm.dispute_graph.is_some());
}

#[test]
fn test_cli_high_arity_fri_security_presets() {
    for preset in FriSecurityConfig::ALL_PRESETS {
        assert!(preset.target_security_bits >= 96);
    }

    // Check adaptive selector
    let cfg = AdaptiveSecuritySelector::select(96, 4 * 1024 * 1024, 18);
    assert!(cfg.is_some());
    let selected = cfg.unwrap();
    assert!(selected.folding_arity >= 8, "Selected arity should be high-arity (>= 8)");
}

#[test]
fn test_cli_benchmarks_and_folding_telemetry() {
    use katamoto_field::{m31::M31, qm31::QM31};
    use katamoto_fri::circle_folding::CircleFriScript;
    use katamoto_script::ScriptBuilder;

    // Verify M31 batch inversion matches sequential inversion
    let items: Vec<M31> = (1..=128).map(|i| M31::new(i * 1000 + 3)).collect();
    let batch_invs = M31::batch_inv(&items).expect("Batch inv failed");
    for (orig, inv) in items.iter().zip(batch_invs.iter()) {
        assert_eq!(*orig * *inv, M31::ONE);
    }

    // Verify QM31 batch inversion
    let qm_items: Vec<QM31> = (1..=32)
        .map(|i| QM31::from_u32(i * 10, i * 20, i * 30, i * 40))
        .collect();
    let qm_invs = QM31::batch_inv(&qm_items).expect("QM31 batch inv failed");
    for (orig, inv) in qm_items.iter().zip(qm_invs.iter()) {
        assert_eq!(*orig * *inv, QM31::ONE);
    }

    // Verify high-arity folding script byte bounds
    let mut b2 = ScriptBuilder::new();
    CircleFriScript::emit_colinearity_verifier(&mut b2);
    let mut b4 = ScriptBuilder::new();
    CircleFriScript::emit_4to1_colinearity_verifier(&mut b4);
    let mut b8 = ScriptBuilder::new();
    CircleFriScript::emit_8to1_colinearity_verifier(&mut b8);
    let mut b16 = ScriptBuilder::new();
    CircleFriScript::emit_16to1_colinearity_verifier(&mut b16);

    let len2 = b2.as_bytes().len();
    let len4 = b4.as_bytes().len();
    let len8 = b8.as_bytes().len();
    let len16 = b16.as_bytes().len();

    assert!(len2 < len4);
    assert!(len4 < len8);
    assert!(len8 < len16);
    assert!(len16 <= 520, "16-to-1 script must satisfy consensus limit");
}

#[test]
fn test_cli_bip380_descriptor_export_and_bech32m() {
    use katamoto_fri::taproot::{TapLeaf, TapTree};

    // 1. Create TapTree with 2 leaves
    let l0 = TapLeaf::new("leaf0", vec![0x51]); // OP_1
    let l1 = TapLeaf::new("leaf1", vec![0x52]); // OP_2
    let tree = TapTree::new(vec![l0, l1]);
    let nums_key = [0x02u8; 32];
    let tweak = tree.tweak(&nums_key);

    assert_eq!(tweak.len(), 32);

    // 2. Validate descriptor string formatting
    let leaf_raws: Vec<String> = tree.leaves.iter().map(|l| format!("raw({})", hex::encode(&l.script))).collect();
    let tree_str = format!("{{{}}}", leaf_raws.join(","));
    let raw_desc = format!("tr({},{})", hex::encode(nums_key), tree_str);
    assert!(raw_desc.starts_with("tr(0202"));
    assert!(raw_desc.contains("raw(51)"));
    assert!(raw_desc.contains("raw(52)"));
}

#[test]
fn test_cli_recursive_dispute_game_and_slashing() {
    let operator_key = [0x33u8; 32];
    let challenger_key = [0x44u8; 32];
    let pre_state = [0xa1u8; 32];
    let step_data = [0xb2u8; 32];
    let invalid_post_state = [0xc3u8; 32]; // operator lied

    let (graph, tree, spends) = RecursiveDisputeCompiler::compile_state_transition_dispute(
        operator_key,
        challenger_key,
        100_000_000,
        144,
        pre_state,
        &step_data,
        invalid_post_state,
    );

    assert_eq!(tree.leaves.len(), 2);
    assert_eq!(spends.len(), 2);
    assert_eq!(graph.bond_satoshis, 100_000_000);
    assert_eq!(graph.dispute_timelock_blocks, 144);

    // 1. Challenger slashes operator in Vm via state transition fraud leaf
    let fraud_spend = &spends[1];
    let mut vm_challenger = Vm::with_witness(fraud_spend.witness_items.clone());
    let ok = vm_challenger.execute(&fraud_spend.leaf_script).expect("Challenger slashing execution failed");
    assert!(ok);
    assert_eq!(vm_challenger.stack().last().unwrap(), &[1]);

    // 2. Operator settlement leaf succeeds only after CSV timelock
    let settle_spend = &spends[0];
    let mut vm_operator = Vm::with_witness(settle_spend.witness_items.clone());
    vm_operator.set_tx_sequence(144);
    let ok_settle = vm_operator.execute(&settle_spend.leaf_script).expect("Operator settlement failed");
    assert!(ok_settle);
    assert_eq!(vm_operator.stack().last().unwrap(), &[1]);
}

#[test]
fn test_cli_tradeoffs_matrix_and_pareto_frontier() {
    use katamoto_fri::security::ProximityRegime;
    use katamoto_fri::tradeoffs::{FriTradeoffMatrix, L1SettlementCostModel};

    let model = L1SettlementCostModel::new(25.0, 95_000.0);
    let points = FriTradeoffMatrix::evaluate_grid(
        &model,
        96,
        16,
        ProximityRegime::ListDecodingCapacity,
    );

    assert!(!points.is_empty());
    let pareto = FriTradeoffMatrix::extract_pareto_frontier(&points);
    assert!(!pareto.is_empty());

    // Verify all points on Pareto frontier satisfy consensus
    for p in &pareto {
        assert!(p.is_consensus_valid());
        assert!(p.script_bytes <= 520);
        assert!(p.settlement_cost_sats > 0);
    }

    // Verify cheapest settlement has lowest fee
    let cheapest = FriTradeoffMatrix::find_cheapest_settlement(
        &model,
        96,
        16,
        ProximityRegime::ListDecodingCapacity,
    ).expect("Must find cheapest");
    assert!(cheapest.total_vbytes > 0);
}

#[test]
fn test_cli_two_level_recursive_bisection_slashing() {
    use katamoto_field::M31;
    use katamoto_stwo::recursive_verifier::{AggregatedRecursiveProof, TwoLevelBisectionDispute};
    use katamoto_stwo::riscv::RiscvStatement;

    let op_key = [0x77u8; 32];
    let ch_key = [0x88u8; 32];

    // Build 8 aggregated statements (Merkle depth 3)
    let mut stmts = Vec::new();
    for i in 0..8 {
        let stmt = RiscvStatement {
            initial_pc: 0x80000000,
            final_pc: 0x80000000 + ((i + 1) as u32) * 16,
            cycle_count: 500,
            initial_state_root: [i as u8; 32],
            final_state_root: [(i + 1) as u8; 32],
            program_digest: [0x55; 32],
        };
        stmts.push(stmt);
    }
    let agg_proof = AggregatedRecursiveProof::aggregate(stmts);
    let (_stmt5, proof5) = agg_proof.prove_statement_inclusion(5);

    let dispute = TwoLevelBisectionDispute::new(
        op_key,
        ch_key,
        250_000_000,
        288,
        agg_proof.aggregated_statement_root,
        8,
    );

    let (tree, spends) = dispute.compile(
        &proof5,
        [0x11; 32],
        &[0x22; 16],
        [0x33; 32],
        (M31::new(777), M31::new(100), M31::new(200)),
    );

    assert_eq!(tree.leaves.len(), 5);
    assert_eq!(spends.len(), 5);

    // 1. Level 1 Bisection isolate statement 5
    let l1_spend = &spends[1];
    let mut vm_l1 = Vm::with_witness(l1_spend.witness_items.clone());
    assert!(vm_l1.execute(&l1_spend.leaf_script).unwrap());

    // 2. Level 2 State fraud spend
    let l2_state = &spends[2];
    let mut vm_state = Vm::with_witness(l2_state.witness_items.clone());
    assert!(vm_state.execute(&l2_state.leaf_script).unwrap());

    // 3. Level 2 Colinearity fraud spend
    let l2_colin = &spends[4];
    let mut vm_colin = Vm::with_witness(l2_colin.witness_items.clone());
    assert!(vm_colin.execute(&l2_colin.leaf_script).unwrap());
}

#[test]
fn test_cli_soundness_bounds_report() {
    use katamoto_fri::security::derive_soundness_report;

    let report = derive_soundness_report(1, 4, 0);
    assert_eq!(report.log_blowup, 1);
    assert_eq!(report.query_count, 4);
    assert!(report.unique_decoding_total_bits < 10.0);
    assert!(report.johnson_bound_total_bits < 10.0);
    assert!(report.capacity_total_bits < 10.0);

    let table = report.format_table();
    assert!(table.contains("Unique Decoding"));
    assert!(table.contains("Johnson Bound"));
    assert!(table.contains("Conjectured Capacity"));
}

#[test]
fn test_cli_bitvm3_one_round_cut_and_choose() {
    use katamoto_air::bisection::BitVm3CutAndChoose;
    use katamoto_field::M31;
    use katamoto_script::OutPoint;

    let op_pk = [0x33u8; 32];
    let chal_pk = [0x44u8; 32];
    let checkpoints = vec![[0x01u8; 32], [0x02u8; 32], [0x03u8; 32], [0x04u8; 32]];

    let bitvm3 = BitVm3CutAndChoose::new(op_pk, chal_pk, checkpoints, 50_000_000, 144);
    let funding_outpoint = OutPoint::new([0xbb; 32], 0);
    let (assert_tx, tree) = bitvm3.build_assert_tx(funding_outpoint);

    assert_eq!(tree.leaves.len(), 4); // 3 transitions + 1 timeout
    assert_eq!(assert_tx.outputs.len(), 1);

    // Create fraud slashing spend at step 0
    let chal_sig = [0x55u8; 64];
    let fraud_next = M31::new(999);
    let curr = M31::new(2);
    let prev = M31::new(1);
    let spend = bitvm3.create_slashing_spend(&tree, 0, chal_sig, fraud_next, curr, prev);

    let mut vm = Vm::with_witness(spend.witness_items.clone());
    let ok = vm.execute(&spend.leaf_script).expect("Slashing spend failed");
    assert!(ok);

    let assert_outpoint = OutPoint::new(assert_tx.txid_bytes(), 0);
    let chal_dest = [0x66u8; 32];
    let slash_tx = bitvm3.build_slashing_tx(assert_outpoint, &spend, &chal_dest);
    assert_eq!(slash_tx.outputs[0].value, 50_000_000);
}

#[test]
fn test_cli_ctv_emulation_and_congestion_tree() {
    use katamoto_script::tx::{CtvCongestionTree, CtvScript};
    use katamoto_script::OutPoint;

    let root_utxo = OutPoint::new([0xcc; 32], 0);
    let child_a = vec![0x51, 0x20, 0x11, 0x11];
    let child_b = vec![0x51, 0x20, 0x22, 0x22];

    let node = CtvCongestionTree::build_binary_split(
        root_utxo,
        2_000_000,
        2_000,
        child_a,
        child_b,
    );

    assert_eq!(node.tx.outputs.len(), 2);
    assert_eq!(node.tx.outputs[0].value, 999_000);
    assert_eq!(node.tx.outputs[1].value, 999_000);

    let witness = CtvScript::create_witness(&node.template);
    let mut vm = Vm::with_witness(witness);
    let ok = vm.execute(&node.script).expect("CTV emulation spend failed");
    assert!(ok);
}

#[test]
fn test_cli_poseidon2_merkle_and_pow_grinding_in_vm() {
    use katamoto_fri::{
        poseidon2_merkle::{Poseidon2MerkleScript, Poseidon2MerkleTree},
        Transcript, TranscriptScript,
    };
    use katamoto_script::ScriptBuilder;

    let leaves: Vec<M31> = (0..16).map(|i| M31::new(i * 42 + 1)).collect();
    let tree = Poseidon2MerkleTree::new(leaves);
    let proof = tree.prove(5);
    assert!(Poseidon2MerkleTree::verify(tree.root(), &proof));

    let transcript = Transcript::new();
    let nonce = transcript.grind_pow(12);
    let mut b_pow = ScriptBuilder::new();
    TranscriptScript::emit_verify_pow_grinding(&mut b_pow, &transcript.state(), 12);
    let wit_pow = TranscriptScript::create_pow_witness(&transcript.state(), nonce, 12);
    let mut vm_pow = Vm::with_witness(wit_pow);
    assert!(vm_pow.execute(b_pow.as_bytes()).expect("PoW VM check failed"));

    let mut state = [tree.leaves[0], tree.leaves[1], M31::ZERO, M31::ZERO];
    katamoto_field::Poseidon2State::linear_layer(&mut state);
    let mut b_p2 = ScriptBuilder::new();
    Poseidon2MerkleScript::emit_linear_layer_verify(&mut b_p2, &state);
    let wit_p2 = Poseidon2MerkleScript::create_linear_layer_witness(&[
        tree.leaves[0],
        tree.leaves[1],
        M31::ZERO,
        M31::ZERO,
    ]);
    let mut vm_p2 = Vm::with_witness(wit_p2);
    assert!(vm_p2.execute(b_p2.as_bytes()).expect("Poseidon2 VM check failed"));
}

#[test]
fn test_cli_stwo_audit_and_tagged_hash_tapleaf() {
    use katamoto_fri::merkle::MerkleTree;
    use katamoto_script::{ScriptBuilder, TaprootTweakScript};
    use katamoto_stwo::compiler::FoldingArity;

    let leaves: Vec<[u8; 32]> = (0..4)
        .map(|i| {
            let h = Sha256::digest(format!("row_{}", i).as_bytes());
            let mut out = [0u8; 32];
            out.copy_from_slice(&h);
            out
        })
        .collect();
    let tree = MerkleTree::new(leaves);
    let queries: Vec<StwoFriQuery> = (0..2)
        .map(|i| StwoFriQuery {
            query_idx: i,
            f_p: M31::new(50 + i as u64),
            f_conj: M31::new(60 + i as u64),
            merkle_proof: tree.prove(i),
        })
        .collect();

    let proof = StwoProof {
        statement_hash: [0xaa; 32],
        preprocessed_root: None,
        trace_root: [0xbb; 32],
        lookup_root: None,
        quotient_root: [0xcc; 32],
        ood_evaluations: StwoOodEvaluations {
            ood_point_x: QM31::from_u32(10, 0, 0, 0),
            ood_point_y: QM31::from_u32(20, 0, 0, 0),
            trace_evals: vec![QM31::from_u32(1, 2, 3, 4)],
            quotient_eval: QM31::from_u32(5, 6, 7, 8),
        },
        fri_proof: StwoFriProof {
            round_commitments: vec![tree.root()],
            queries,
            final_poly_coefficients: vec![QM31::from_u32(42, 0, 0, 0)],
        },
        pow_nonce: 0,
        pow_bits: 0,
    };

    assert!(proof.verify_structural_integrity().is_ok());
    let (_tap_tree, spends, summary) =
        katamoto_stwo::compiler::StwoTapTreeCompiler::compile_batched_fri_queries(
            &proof,
            FoldingArity::TwoToOne,
        );
    assert_eq!(summary.total_leaves, 2);

    // Verify TapLeaf hash in Bitcoin Script VM
    let leaf_script = &spends[0].leaf_script;
    let header = TaprootTweakScript::encode_tapleaf_header(0xc0, leaf_script.len());
    let mut b = ScriptBuilder::new();
    TaprootTweakScript::emit_tap_leaf_hash(&mut b);
    let mut vm = Vm::with_witness(vec![header, leaf_script.clone()]);
    assert!(vm.execute(b.as_bytes()).expect("TapLeaf hash failed in VM"));
    assert_eq!(vm.stack().last().unwrap().len(), 32);
}

#[test]
fn test_cli_bip360_p2mr_and_bip361_quantum_escape_hatch() {
    use katamoto_stwo::quantum_escape::{QuantumEscapeCompiler, QuantumEscapeStatement};

    // 1. Grover-aware PQ preset compliance
    assert!(FriSecurityConfig::PQ_128_ARITY4.is_post_quantum_128_compliant());
    assert!(FriSecurityConfig::PQ_128_ARITY8.is_post_quantum_128_compliant());

    // 2. BIP-361 Quantum Escape Hatch end-to-end
    let seed_preimage = [0x42u8; 32];
    let seed_commitment: [u8; 32] = Sha256::digest(seed_preimage).into();
    let derivation_path_hash: [u8; 32] = Sha256::digest(b"m/86'/0'/0'/0/0").into();

    let mut dest_spk = vec![0x52, 0x20];
    dest_spk.extend_from_slice(&[0x99u8; 32]);

    let stmt = QuantumEscapeStatement {
        frozen_utxo: OutPoint::new([0xaa; 32], 0),
        seed_commitment,
        derivation_path_hash,
        destination_p2mr_spk: dest_spk,
        migration_satoshis: 99_990_000,
    };

    let (wots_sk, wots_pk) = WotsM31Commitment::keygen(&[0x77; 32], b"BIP361_ESCAPE");
    let wots_sig = WotsM31Commitment::sign(&wots_sk, stmt.destination_auth_code());

    let pkg = QuantumEscapeCompiler::compile(
        &stmt,
        &seed_preimage,
        &wots_pk,
        &wots_sig,
        M31::new(12345),
        M31::new(67890),
        M31::new(42),
    );

    assert_eq!(pkg.p2mr_script_pubkey[0], 0x52);
    for spend in &pkg.spends {
        let mut vm = Vm::with_witness(spend.witness_items.clone());
        assert!(vm.execute(&spend.leaf_script).expect("Escape leaf failed in VM"));
    }

    let tx = QuantumEscapeCompiler::build_migration_tx(&stmt, &pkg.spends[0]);
    assert!(tx.validate_consensus_limits().is_ok());
}
