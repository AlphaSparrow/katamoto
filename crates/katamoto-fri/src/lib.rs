pub mod batch_merkle;
pub mod circle_folding;
pub mod folding;
pub mod merkle;
pub mod poseidon2_merkle;
pub mod quaternary_merkle;
pub mod security;
pub mod taproot;
pub mod tradeoffs;
pub mod transcript;

pub use batch_merkle::{
    BatchMerkleScript, BatchMerkleTree, MixedBatchMerkleScript, MixedBatchMerkleTree, MixedColumn,
};
pub use circle_folding::{
    CircleFri16To1Step, CircleFri4To1Step, CircleFri8To1Step, CircleFriRoundQuery,
    CircleFriScript, CircleFriXStep, CircleFriYStep, PackedCircleFriWitness,
};
pub use folding::{FriQueryStep, FriRoundQuery, FriScript};
pub use merkle::{hash_node, MerkleProof, MerkleScript, MerkleTree};
pub use poseidon2_merkle::{
    Poseidon2MerkleProof, Poseidon2MerkleScript, Poseidon2MerkleStep, Poseidon2MerkleTree,
};
pub use quaternary_merkle::{
    hash_4_nodes, QuaternaryMerkleProof, QuaternaryMerkleScript, QuaternaryMerkleStep,
    QuaternaryMerkleTree,
};
pub use security::{
    derive_soundness_report, AdaptiveSecuritySelector, FriSecurityConfig, ListDecodingCalculator,
    ProofSizeBudgetOptimizer, ProximityRegime, QueryDomainSampler, SettlementEstimate,
    SoundnessDerivationReport,
};
pub use taproot::{
    tagged_hash, TapLeaf, TapTree, TaprootSpendMode, TaprootStarkSpend, BIP341_NUMS_POINT,
    TAPSCRIPT_LEAF_VERSION,
};
pub use tradeoffs::{FriTradeoffMatrix, L1SettlementCostModel, TradeoffPoint};
pub use transcript::{Transcript, TranscriptScript, TRANSCRIPT_INIT_SEED};

#[cfg(test)]
mod tests {
    use super::*;
    use katamoto_script::{ScriptBuilder, Vm};
    use sha2::{Digest, Sha256};

    #[test]
    fn test_merkle_tree_proof_verification_with_op_cat() {
        let mut leaves = Vec::new();
        for i in 0..16 {
            let hash = Sha256::digest(format!("execution_trace_row_{}", i).as_bytes());
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&hash);
            leaves.push(arr);
        }

        let tree = MerkleTree::new(leaves);
        let root = tree.root();
        assert_eq!(tree.depth(), 4);

        // Prove leaf 7
        let proof = tree.prove(7);
        assert_eq!(proof.siblings.len(), 4);

        // Build Bitcoin Script verifier with BIP-347 OP_CAT
        let mut builder = ScriptBuilder::new();
        MerkleScript::emit_verifier(&mut builder, tree.depth(), &root);

        // Setup witness stack
        let witness = MerkleScript::create_witness(&proof);

        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Merkle verification script failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        println!(
            "Depth 4 Merkle Verification Stats: opcodes={}, max_stack_depth={}",
            vm.stats().opcodes_executed,
            vm.stats().max_stack_depth
        );
    }

    #[test]
    fn test_large_merkle_tree_depth_8() {
        let mut leaves = Vec::new();
        for i in 0..256 {
            let hash = Sha256::digest(format!("trace_{}", i).as_bytes());
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&hash);
            leaves.push(arr);
        }

        let tree = MerkleTree::new(leaves);
        let root = tree.root();
        assert_eq!(tree.depth(), 8);

        // Prove leaf 189
        let proof = tree.prove(189);

        let mut builder = ScriptBuilder::new();
        MerkleScript::emit_verifier(&mut builder, tree.depth(), &root);

        let witness = MerkleScript::create_witness(&proof);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Depth 8 verification failed");
        assert!(ok);

        println!(
            "Depth 8 (256 leaves) Merkle Verification Stats: opcodes={}, max_stack_depth={}",
            vm.stats().opcodes_executed,
            vm.stats().max_stack_depth
        );
    }

    #[test]
    fn test_fiat_shamir_transcript_verification_in_script() {
        let mut transcript = Transcript::new();
        let trace_root = [0x42u8; 32];
        transcript.absorb(&trace_root);

        let (challenge, prefix, suffix) = transcript.squeeze_m31_challenge();
        assert!(challenge.value() < (katamoto_field::M31_P as u32));

        // Test in Bitcoin Script:
        // 1. Absorb gadget verification:
        let initial_state = Transcript::new().state();
        let mut b1 = ScriptBuilder::new();
        b1.push_slice(&initial_state);
        b1.push_slice(&trace_root);
        TranscriptScript::emit_absorb(&mut b1);

        let mut vm1 = Vm::new();
        let ok1 = vm1.execute(b1.as_bytes()).unwrap();
        assert!(ok1);
        // After absorbing trace_root, stack has new state
        let mut expected_after_absorb = Sha256::new();
        expected_after_absorb.update(initial_state);
        expected_after_absorb.update(trace_root);
        assert_eq!(vm1.stack()[0], expected_after_absorb.finalize().to_vec());

        // 2. Challenge extraction verification:
        let current_state = transcript.state();
        let witness = TranscriptScript::create_challenge_witness(&current_state, &prefix, &suffix);

        let mut b2 = ScriptBuilder::new();
        TranscriptScript::emit_verify_challenge_extraction(&mut b2);

        let mut vm2 = Vm::with_witness(witness);
        let ok2 = vm2.execute(b2.as_bytes()).expect("Challenge extraction script failed");
        assert!(ok2);
        assert_eq!(vm2.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_integrated_fri_round_verification() {
        use katamoto_field::M31;

        // Build a layer tree of 8 evaluations
        let mut leaves = Vec::new();
        for i in 0..8 {
            let hash = Sha256::digest(format!("eval_layer_{}", i).as_bytes());
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&hash);
            leaves.push(arr);
        }
        let tree = MerkleTree::new(leaves);
        let root = tree.root();

        // Query point: x = 12345, -x = M31_P - 12345
        let x = M31::new(12345);
        let fx = M31::new(6789);
        let f_neg_x = M31::new(4321);
        let alpha = M31::new(999);

        let step = FriQueryStep::new(x, fx, f_neg_x, alpha);

        // Prove leaf 2 (for fx) and leaf 5 (for f_neg_x)
        let proof_fx = tree.prove(2);
        let proof_f_neg_x = tree.prove(5);

        let query = FriRoundQuery {
            step,
            fx_merkle_proof: proof_fx,
            f_neg_x_merkle_proof: proof_f_neg_x,
        };

        let mut builder = ScriptBuilder::new();
        FriScript::emit_integrated_round_verifier(&mut builder, tree.depth(), &root);

        let witness = FriScript::create_integrated_witness(&query);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Integrated FRI round verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        println!(
            "Integrated FRI Round Verifier Stats: opcodes={}, max_stack_depth={}, script_size={} B",
            vm.stats().opcodes_executed,
            vm.stats().max_stack_depth,
            builder.len()
        );
    }

    #[test]
    fn test_taproot_stark_tree_and_leaf_spend() {
        use katamoto_field::M31;

        // Leaf 0: Fiat-Shamir Transcript Leaf
        let mut transcript = Transcript::new();
        let dummy_trace_root = [0x77u8; 32];
        transcript.absorb(&dummy_trace_root);
        let (_challenge, _prefix, _suffix) = transcript.squeeze_m31_challenge();
        let mut b0 = ScriptBuilder::new();
        TranscriptScript::emit_verify_challenge_extraction(&mut b0);
        let leaf_0 = TapLeaf::new("fiat_shamir_leaf", b0.to_bytes());

        // Leaf 1: FRI Colinearity Leaf
        let x = M31::new(12345);
        let fx = M31::new(6789);
        let f_neg_x = M31::new(4321);
        let alpha = M31::new(999);
        let step = FriQueryStep::new(x, fx, f_neg_x, alpha);
        let (lhs, t1, t2) = step.decompose();
        let mut b1 = ScriptBuilder::new();
        FriScript::emit_colinearity_verifier(&mut b1);
        let leaf_1 = TapLeaf::new("fri_colinearity_leaf", b1.to_bytes());

        // Assemble TapTree containing both leaves
        let tap_tree = TapTree::new(vec![leaf_0.clone(), leaf_1.clone()]);
        let tree_root = tap_tree.root();
        assert_ne!(tree_root, [0u8; 32]);

        // Simulated internal NUMS key (H point on secp256k1)
        let internal_key = [0x02u8; 32];
        let tweak = tap_tree.tweak(&internal_key);
        assert_ne!(tweak, [0u8; 32]);

        // Generate control block for Leaf 1 (FRI Colinearity)
        let ctrl_block_1 = tap_tree.control_block(1, &internal_key);
        assert_eq!(ctrl_block_1.len(), 33 + 32); // version (1) + internal_key (32) + 1 sibling (32)

        // Generate full witness spend package
        let witness_items = FriScript::create_colinearity_witness(lhs, t1, t2);
        let spend = TaprootStarkSpend::new(
            &leaf_1.name,
            witness_items.clone(),
            leaf_1.script.clone(),
            ctrl_block_1,
        );
        assert!(spend.total_witness_size() > 0);

        // Execute Leaf 1 in the Bitcoin Script VM with its witness items
        let mut vm = Vm::with_witness(witness_items);
        let ok = vm.execute(&leaf_1.script).expect("Taproot leaf 1 execution failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        println!(
            "Taproot STARK Tree Verified: TapTreeRoot={}, Witness Size={} B",
            hex::encode(tree_root),
            spend.total_witness_size()
        );

        // Build complete Bitcoin transaction spending this STARK leaf
        let funding_outpoint = katamoto_script::OutPoint::new([0x33u8; 32], 0);
        let dest_spk = katamoto_script::TxOut::op_return(b"KATAMOTO_STARK_SETTLED", 0).script_pubkey;
        let tx = spend.build_spending_tx(funding_outpoint, dest_spk, 50_000);

        assert!(tx.has_witness());
        assert!(tx.validate_consensus_limits().is_ok());
        let raw_tx_hex = tx.to_hex();
        assert!(!raw_tx_hex.is_empty());
        let rpc_req = katamoto_script::TestMempoolAccept::format_rpc_request(&raw_tx_hex);
        assert!(rpc_req.contains("testmempoolaccept"));
    }

    #[test]
    fn test_circle_fri_two_stage_folding_verification() {
        use katamoto_field::circle::circle_subgroup_generator;
        use katamoto_field::M31;

        // Domain generator of order 8
        let gen = circle_subgroup_generator(3);
        let p = gen;
        let _p_conj = p.conjugate();

        let f_p = M31::new(112233);
        let f_conj = M31::new(445566);
        let alpha = M31::new(778899);

        // 1. Stage 1: y-folding
        let y_step = CircleFriYStep::new(p, f_p, f_conj, alpha);
        let (lhs_y, t1_y, t2_y) = y_step.decompose();
        assert_eq!(lhs_y, t1_y + t2_y);

        // 2. Stage 2: x-folding
        let f_neg_x = M31::new(998877);
        let alpha_x = M31::new(332211);
        let x_step = CircleFriXStep::new(p.x, y_step.next_f, f_neg_x, alpha_x);
        let (lhs_x, t1_x, t2_x) = x_step.decompose();
        assert_eq!(lhs_x, t1_x + t2_x);

        // 3. Merkle commitments for Circle Domain evaluations
        let mut leaves = Vec::new();
        for i in 0..8 {
            let hash = Sha256::digest(format!("circle_eval_{}", i).as_bytes());
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&hash);
            leaves.push(arr);
        }
        let tree = MerkleTree::new(leaves);
        let root = tree.root();

        let proof_p = tree.prove(1);
        let proof_conj = tree.prove(7);

        let query = CircleFriRoundQuery {
            y_step,
            proof_p,
            proof_conj,
        };

        let mut builder = ScriptBuilder::new();
        CircleFriScript::emit_integrated_circle_round_verifier(&mut builder, tree.depth(), &root);

        let witness = CircleFriScript::create_integrated_witness(&query);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Circle FRI round execution failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        println!(
            "Circle FRI Verifier: Depth={}, Script Size={} B, Opcodes={}, Max Stack={}",
            tree.depth(),
            builder.len(),
            builder.opcode_count(),
            vm.stats().max_stack_depth
        );
    }

    #[test]
    fn test_batch_merkle_tree_multi_column_verification() {
        use katamoto_field::M31;

        // 3 trace columns of length 8
        let col0: Vec<M31> = (0..8).map(|i| M31::new(i * 10)).collect();
        let col1: Vec<M31> = (0..8).map(|i| M31::new(i * 20 + 1)).collect();
        let col2: Vec<M31> = (0..8).map(|i| M31::new(i * 30 + 2)).collect();

        let batch_tree = BatchMerkleTree::new(&[col0, col1, col2]);
        assert_eq!(batch_tree.depth(), 3);
        let root = batch_tree.root();

        // Prove row 5
        let (row_vals, proof) = batch_tree.prove_row(5);
        assert_eq!(row_vals.len(), 3);
        assert_eq!(row_vals[0].value(), 50);
        assert_eq!(row_vals[1].value(), 101);
        assert_eq!(row_vals[2].value(), 152);

        // Build Bitcoin Script verifier that reconstructs leaf from 3 columns and verifies path
        let mut builder = ScriptBuilder::new();
        BatchMerkleScript::emit_row_verifier(&mut builder, 3, batch_tree.depth(), &root);

        let witness = BatchMerkleScript::create_row_witness(&row_vals, &proof);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Batch Merkle verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_pow_grinding_verification() {
        let transcript = Transcript::new();
        let state = transcript.state();

        // 1. Byte-aligned difficulty (8 bits = 1 leading 0x00 byte)
        let pow_bits_8 = 8;
        let nonce_8 = transcript.grind_pow(pow_bits_8);
        assert!(Transcript::verify_pow(&state, nonce_8, pow_bits_8));

        let mut builder_8 = ScriptBuilder::new();
        TranscriptScript::emit_verify_pow_grinding(&mut builder_8, &state, pow_bits_8);
        let witness_8 = TranscriptScript::create_pow_witness(&state, nonce_8, pow_bits_8);

        let mut vm_8 = Vm::with_witness(witness_8);
        let ok_8 = vm_8.execute(builder_8.as_bytes()).expect("PoW 8-bit verification failed");
        assert!(ok_8);

        // 2. Sub-byte difficulty (12 bits = 1 byte zero + high nibble zero)
        let pow_bits_12 = 12;
        let nonce_12 = transcript.grind_pow(pow_bits_12);
        assert!(Transcript::verify_pow(&state, nonce_12, pow_bits_12));

        let mut builder_12 = ScriptBuilder::new();
        TranscriptScript::emit_verify_pow_grinding(&mut builder_12, &state, pow_bits_12);
        let witness_12 = TranscriptScript::create_pow_witness(&state, nonce_12, pow_bits_12);

        let mut vm_12 = Vm::with_witness(witness_12);
        let ok_12 = vm_12.execute(builder_12.as_bytes()).expect("PoW 12-bit verification failed");
        assert!(ok_12);

        // 3. Soundness regression: empty partial_byte bypass & negative 0x80..0xff byte must fail
        let bad_nonce = 0u64;
        let mut bad_hasher = Sha256::new();
        bad_hasher.update(state);
        bad_hasher.update(bad_nonce.to_le_bytes());
        let bad_hash = bad_hasher.finalize();
        // Attempt empty partial_byte bypass with full suffix
        let bypass_witness = vec![
            bad_hash[1..].to_vec(),
            vec![],
            bad_nonce.to_le_bytes().to_vec(),
        ];
        let mut vm_bypass = Vm::with_witness(bypass_witness);
        assert!(
            vm_bypass.execute(builder_12.as_bytes()).is_err(),
            "Empty partial_byte PoW bypass must be rejected"
        );

        // 4. QM31 challenge squeezing determinism
        let mut t1 = Transcript::new();
        let mut t2 = Transcript::new();
        assert_eq!(t1.squeeze_qm31_challenge(), t2.squeeze_qm31_challenge());
    }

    #[test]
    fn test_mixed_batch_merkle_tree_multi_column_verification() {
        use katamoto_field::M31;

        // 3 columns of different lengths:
        // Col 0: log_size 4 (16 elements)
        // Col 1: log_size 3 (8 elements)
        // Col 2: log_size 2 (4 elements)
        let col0 = MixedColumn::new((0..16).map(|i| M31::new(i * 10)).collect());
        let col1 = MixedColumn::new((0..8).map(|i| M31::new(i * 20 + 1)).collect());
        let col2 = MixedColumn::new((0..4).map(|i| M31::new(i * 30 + 2)).collect());

        let mixed_tree = MixedBatchMerkleTree::new(vec![col0, col1, col2]);
        assert_eq!(mixed_tree.depth(), 4);
        assert_eq!(mixed_tree.max_log_size, 4);
        let root = mixed_tree.root();

        // Prove row index 11 (binary 1011):
        // Col 0 at: 11 >> (4 - 4) = 11 -> 110
        // Col 1 at: 11 >> (4 - 3) = 5  -> 101
        // Col 2 at: 11 >> (4 - 2) = 2  -> 62
        let (row_vals, proof) = mixed_tree.prove_row(11);
        assert_eq!(row_vals.len(), 3);
        assert_eq!(row_vals[0].value(), 110);
        assert_eq!(row_vals[1].value(), 101);
        assert_eq!(row_vals[2].value(), 62);

        let mut builder = ScriptBuilder::new();
        MixedBatchMerkleScript::emit_row_verifier(&mut builder, 3, mixed_tree.depth(), &root);

        let witness = MixedBatchMerkleScript::create_row_witness(&row_vals, &proof);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Mixed Batch Merkle verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_high_arity_4to1_circle_folding_verification() {
        use katamoto_field::circle::circle_subgroup_generator;
        use katamoto_field::M31;

        // Subgroup generator of order 8
        let gen = circle_subgroup_generator(3);
        let p = gen;

        // 4 sibling evaluations
        let v00 = M31::new(100);
        let v01 = M31::new(200);
        let v10 = M31::new(300);
        let v11 = M31::new(400);
        let alpha_y = M31::new(42);
        let alpha_x = M31::new(99);

        let step_4to1 = CircleFri4To1Step::new(p, v00, v01, v10, v11, alpha_y, alpha_x);
        let triples = step_4to1.decompose();
        assert_eq!(triples.len(), 3);
        assert_eq!(triples[0].0, triples[0].1 + triples[0].2);
        assert_eq!(triples[1].0, triples[1].1 + triples[1].2);
        assert_eq!(triples[2].0, triples[2].1 + triples[2].2);

        // Verify in Bitcoin Script VM
        let mut builder = ScriptBuilder::new();
        CircleFriScript::emit_4to1_colinearity_verifier(&mut builder);
        let witness = CircleFriScript::create_4to1_witness(&step_4to1);

        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("4-to-1 verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        println!(
            "High-Arity 4-to-1 Fold Verified: Script Size={} B, Opcodes={}, Stack Depth={}",
            builder.len(),
            builder.opcode_count(),
            vm.stats().max_stack_depth
        );
    }

    #[test]
    fn test_preimage_bound_4to1_circle_folding_with_merkle_auth() {
        use katamoto_field::circle::circle_subgroup_generator;
        use katamoto_field::M31;

        // Subgroup generator of order 8
        let gen = circle_subgroup_generator(3);
        let p = gen;

        // 4 sibling evaluations
        let v00 = M31::new(123);
        let v01 = M31::new(456);
        let v10 = M31::new(789);
        let v11 = M31::new(1011);
        let alpha_y = M31::new(55);
        let alpha_x = M31::new(77);

        let step_4to1 = CircleFri4To1Step::new(p, v00, v01, v10, v11, alpha_y, alpha_x);

        // Pack 4 siblings into 16-byte leaf preimage and compute leaf hash
        let leaf_bytes = PackedCircleFriWitness::pack_4_siblings(v00, v01, v10, v11);
        let leaf_hash: [u8; 32] = Sha256::digest(&leaf_bytes).into();

        // Construct 4-leaf Merkle tree (depth 2)
        let leaves = vec![
            [0x11u8; 32],
            leaf_hash,
            [0x22u8; 32],
            [0x33u8; 32],
        ];
        let tree = MerkleTree::new(leaves);
        let root = tree.root();
        let proof = tree.prove(1);

        // Build Bitcoin Script verifier with preimage binding and 4-to-1 colinearity
        let mut builder = ScriptBuilder::new();
        CircleFriScript::emit_preimage_bound_4to1_verifier(&mut builder, tree.depth(), &root);

        let witness = CircleFriScript::create_preimage_bound_4to1_witness(&step_4to1, &proof);
        let mut vm = Vm::with_witness(witness.clone());
        let ok = vm.execute(builder.as_bytes()).expect("Preimage-bound 4-to-1 verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        // Negative test: verify tampered field evaluation in leaf preimage is rejected
        let mut tampered_witness = witness;
        let last_idx = tampered_witness.len() - 1; // v00 is at the top of stack
        tampered_witness[last_idx][0] ^= 0x01;
        let mut tampered_vm = Vm::with_witness(tampered_witness);
        let tampered_res = tampered_vm.execute(builder.as_bytes());
        let passed = match tampered_res {
            Ok(res) => res && tampered_vm.stack().last().map(|s| s.as_slice()) == Some(&[1]),
            Err(_) => false,
        };
        assert!(!passed, "Tampered preimage evaluation must fail verification in Vm");
    }

    #[test]
    fn test_high_arity_8to1_circle_folding_with_witness_packing() {
        use katamoto_field::circle::circle_subgroup_generator;
        use katamoto_field::M31;

        // Subgroup generator of order 32 ensures pi(x_a) != 0 for 3-layer folding
        let gen = circle_subgroup_generator(5);
        let point_a = gen;

        let vals_a = [M31::new(11), M31::new(22), M31::new(33), M31::new(44)];
        let vals_b = [M31::new(55), M31::new(66), M31::new(77), M31::new(88)];

        // Test witness packing
        let packed_4 = PackedCircleFriWitness::pack_4_siblings(vals_a[0], vals_a[1], vals_a[2], vals_a[3]);
        assert_eq!(packed_4.len(), 16);

        let mut all_8 = [M31::ZERO; 8];
        all_8[..4].copy_from_slice(&vals_a);
        all_8[4..].copy_from_slice(&vals_b);
        let packed_8 = PackedCircleFriWitness::pack_8_siblings(&all_8);
        assert_eq!(packed_8.len(), 32);

        let alpha_y = M31::new(17);
        let alpha_x = M31::new(31);
        let alpha_pi = M31::new(53);

        let step_8to1 = CircleFri8To1Step::new(point_a, vals_a, vals_b, alpha_y, alpha_x, alpha_pi);
        let triples = step_8to1.decompose();
        assert_eq!(triples.len(), 7);
        for (i, t) in triples.iter().enumerate() {
            assert_eq!(t.0, t.1 + t.2, "Triple {} failed", i);
        }

        // Verify in Bitcoin Script VM
        let mut builder = ScriptBuilder::new();
        CircleFriScript::emit_8to1_colinearity_verifier(&mut builder);
        let witness = CircleFriScript::create_8to1_witness(&step_8to1);

        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("8-to-1 verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        println!(
            "High-Arity 8-to-1 Fold Verified: Script Size={} B, Opcodes={}, Stack Depth={} (Intermediate Merkle Roots Saved: 2)",
            builder.len(),
            builder.opcode_count(),
            vm.stats().max_stack_depth
        );
    }

    #[test]
    fn test_high_arity_16to1_circle_folding_with_witness_packing() {
        use katamoto_field::circle::circle_subgroup_generator;
        use katamoto_field::M31;

        // Subgroup generator of order 64 ensures non-zero denominators for 4-layer folding
        let gen = circle_subgroup_generator(6);
        let point_a = gen;

        let vals_a = [
            M31::new(10), M31::new(20), M31::new(30), M31::new(40),
            M31::new(50), M31::new(60), M31::new(70), M31::new(80),
        ];
        let vals_b = [
            M31::new(15), M31::new(25), M31::new(35), M31::new(45),
            M31::new(55), M31::new(65), M31::new(75), M31::new(85),
        ];

        let mut all_16 = [M31::ZERO; 16];
        all_16[..8].copy_from_slice(&vals_a);
        all_16[8..].copy_from_slice(&vals_b);
        let packed_16 = PackedCircleFriWitness::pack_16_siblings(&all_16);
        assert_eq!(packed_16.len(), 64);

        let alpha_y = M31::new(13);
        let alpha_x = M31::new(29);
        let alpha_pi = M31::new(47);
        let alpha_pi2 = M31::new(71);

        let step_16to1 = CircleFri16To1Step::new(
            point_a, vals_a, vals_b, alpha_y, alpha_x, alpha_pi, alpha_pi2,
        );
        let triples = step_16to1.decompose();
        assert_eq!(triples.len(), 15);
        for (i, t) in triples.iter().enumerate() {
            assert_eq!(t.0, t.1 + t.2, "16-to-1 Triple {} failed", i);
        }

        // Verify in Bitcoin Script VM
        let mut builder = ScriptBuilder::new();
        CircleFriScript::emit_16to1_colinearity_verifier(&mut builder);
        let witness = CircleFriScript::create_16to1_witness(&step_16to1);

        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("16-to-1 verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        println!(
            "High-Arity 16-to-1 Fold Verified: Script Size={} B, Opcodes={}, Stack Depth={} (Intermediate Merkle Roots Saved: 3 / 75% reduction)",
            builder.len(),
            builder.opcode_count(),
            vm.stats().max_stack_depth
        );
    }

    #[test]
    fn test_soundness_vulnerability_unbound_colinearity_witness() {
        use katamoto_script::builder::encode_num;

        // An attacker feeds arbitrary witness values where LHS = T1 + T2 (e.g. 10 = 3 + 7).
        // Neither T1 nor T2 are bound to the actual polynomial evaluations f(P) or f(-P).
        let attacker_lhs = 10i64;
        let attacker_t1 = 3i64;
        let attacker_t2 = 7i64;

        let mut builder = ScriptBuilder::new();
        CircleFriScript::emit_colinearity_verifier(&mut builder);

        let unconstrained_witness = vec![
            encode_num(attacker_lhs),
            encode_num(attacker_t1),
            encode_num(attacker_t2),
        ];

        let mut vm = Vm::with_witness(unconstrained_witness);
        let ok = vm.execute(builder.as_bytes()).expect("Execution should complete");
        // This evaluates to TRUE! This confirms the reviewer's finding:
        // the unconstrained colinearity verifier alone does not bind T1 and T2 to Merkle leaf preimages.
        assert!(ok, "Soundness vulnerability confirmed: unconstrained witness passes");
    }

    #[test]
    fn test_soundness_preimage_bound_round_rejects_tampered_evaluation() {
        use katamoto_field::circle::circle_subgroup_generator;
        use katamoto_field::M31;

        let gen = circle_subgroup_generator(3);
        let f_p = M31::new(112233);
        let f_conj = M31::new(445566);
        let alpha = M31::new(778899);

        let y_step = CircleFriYStep::new(gen, f_p, f_conj, alpha);
        let (lhs, t1, t2) = y_step.decompose();

        // Construct Merkle tree where leaf 3 is SHA256(f_p || f_conj)
        let mut leaves = Vec::new();
        for i in 0..8 {
            if i == 3 {
                let mut data = Vec::new();
                data.extend_from_slice(&f_p.value().to_le_bytes());
                data.extend_from_slice(&f_conj.value().to_le_bytes());
                leaves.push(Sha256::digest(&data).into());
            } else {
                leaves.push(Sha256::digest(format!("dummy_leaf_{}", i).as_bytes()).into());
            }
        }
        let tree = MerkleTree::new(leaves);
        let root = tree.root();
        let proof = tree.prove(3);

        let mut builder = ScriptBuilder::new();
        CircleFriScript::emit_preimage_bound_round_verifier(&mut builder, tree.depth(), &root);

        // ATTACK: Attacker tampers with f_p (e.g. 112234 instead of 112233)
        let tampered_f_p = M31::new(112234);
        let tampered_witness = CircleFriScript::create_preimage_bound_witness(
            tampered_f_p, f_conj, &proof, lhs, t1, t2,
        );

        let mut vm = Vm::with_witness(tampered_witness);
        let res = vm.execute(builder.as_bytes());
        // Must fail with EqualVerify failure during Merkle path check!
        assert!(res.is_err(), "Tampered evaluation MUST be rejected by preimage-bound verifier");
    }

    #[test]
    fn test_soundness_preimage_bound_round_rejects_tampered_colinearity() {
        use katamoto_field::circle::circle_subgroup_generator;
        use katamoto_field::M31;

        let gen = circle_subgroup_generator(3);
        let f_p = M31::new(112233);
        let f_conj = M31::new(445566);
        let alpha = M31::new(778899);

        let y_step = CircleFriYStep::new(gen, f_p, f_conj, alpha);
        let (lhs, t1, _t2) = y_step.decompose();

        // Construct Merkle tree where leaf 3 is SHA256(f_p || f_conj)
        let mut leaves = Vec::new();
        for i in 0..8 {
            if i == 3 {
                let mut data = Vec::new();
                data.extend_from_slice(&f_p.value().to_le_bytes());
                data.extend_from_slice(&f_conj.value().to_le_bytes());
                leaves.push(Sha256::digest(&data).into());
            } else {
                leaves.push(Sha256::digest(format!("dummy_leaf_{}", i).as_bytes()).into());
            }
        }
        let tree = MerkleTree::new(leaves);
        let root = tree.root();
        let proof = tree.prove(3);

        let mut builder = ScriptBuilder::new();
        CircleFriScript::emit_preimage_bound_round_verifier(&mut builder, tree.depth(), &root);

        // ATTACK: Valid Merkle evaluation, but tampered colinearity T2
        let tampered_t2 = M31::new(999999);
        let tampered_witness = CircleFriScript::create_preimage_bound_witness(
            f_p, f_conj, &proof, lhs, t1, tampered_t2,
        );

        let mut vm = Vm::with_witness(tampered_witness);
        let res = vm.execute(builder.as_bytes());
        // Must fail because LHS != T1 + tampered_T2
        assert!(res.is_err(), "Tampered colinearity MUST be rejected");
    }

    #[test]
    fn test_soundness_preimage_bound_round_valid_proof_succeeds() {
        use katamoto_field::circle::circle_subgroup_generator;
        use katamoto_field::M31;

        let gen = circle_subgroup_generator(3);
        let f_p = M31::new(112233);
        let f_conj = M31::new(445566);
        let alpha = M31::new(778899);

        let y_step = CircleFriYStep::new(gen, f_p, f_conj, alpha);
        let (lhs, t1, t2) = y_step.decompose();

        // Construct Merkle tree where leaf 3 is SHA256(f_p || f_conj)
        let mut leaves = Vec::new();
        for i in 0..8 {
            if i == 3 {
                let mut data = Vec::new();
                data.extend_from_slice(&f_p.value().to_le_bytes());
                data.extend_from_slice(&f_conj.value().to_le_bytes());
                leaves.push(Sha256::digest(&data).into());
            } else {
                leaves.push(Sha256::digest(format!("dummy_leaf_{}", i).as_bytes()).into());
            }
        }
        let tree = MerkleTree::new(leaves);
        let root = tree.root();
        let proof = tree.prove(3);

        let mut builder = ScriptBuilder::new();
        CircleFriScript::emit_preimage_bound_round_verifier(&mut builder, tree.depth(), &root);

        let valid_witness = CircleFriScript::create_preimage_bound_witness(
            f_p, f_conj, &proof, lhs, t1, t2,
        );

        let mut vm = Vm::with_witness(valid_witness);
        let ok = vm.execute(builder.as_bytes()).expect("Valid preimage-bound round must pass");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_quaternary_merkle_tree_proof_and_script_verification() {
        // Build 16 leaves (quaternary depth = 2: 16 -> 4 -> 1)
        let mut leaves = Vec::new();
        for i in 0..16 {
            let h = Sha256::digest(format!("quaternary_circle_eval_{}", i).as_bytes());
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&h);
            leaves.push(arr);
        }

        let tree = QuaternaryMerkleTree::new(leaves);
        let root = tree.root();
        assert_eq!(tree.depth(), 2, "16-leaf quaternary tree has depth 2");

        // 1. Prove leaf index 11 (in group 2, selector 3, layer 1 group 0 selector 2)
        let proof11 = tree.prove(11);
        assert_eq!(proof11.steps.len(), 2);
        assert_eq!(proof11.steps[0].selector, 3); // 11 % 4 = 3
        assert_eq!(proof11.steps[1].selector, 2); // (11 / 4) % 4 = 2

        let mut builder = ScriptBuilder::new();
        QuaternaryMerkleScript::emit_verifier(&mut builder, tree.depth(), &root);

        let witness11 = QuaternaryMerkleScript::create_witness(&proof11);
        let mut vm = Vm::with_witness(witness11);
        let ok = vm.execute(builder.as_bytes()).expect("Quaternary Merkle proof must verify");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        // 2. Reject tampered sibling hash
        let mut bad_proof = proof11.clone();
        bad_proof.steps[0].children[0][0] ^= 0x01;
        let bad_wit = QuaternaryMerkleScript::create_witness(&bad_proof);
        let mut bad_vm = Vm::with_witness(bad_wit);
        assert!(bad_vm.execute(builder.as_bytes()).is_err());

        // 3. Reject tampered selector (wrong path)
        let mut bad_sel_proof = proof11.clone();
        bad_sel_proof.steps[0].selector = 1; // Claiming child 1 instead of 3
        let bad_sel_wit = QuaternaryMerkleScript::create_witness(&bad_sel_proof);
        let mut bad_sel_vm = Vm::with_witness(bad_sel_wit);
        assert!(bad_sel_vm.execute(builder.as_bytes()).is_err());
    }

    #[test]
    fn test_bip360_p2mr_and_bip341_nums_quantum_safety() {
        let tree = TapTree::new(vec![
            TapLeaf::new("leaf_0", vec![0x51]),
            TapLeaf::new("leaf_1", vec![0x52]),
        ]);

        // 1. BIP-360 P2MR scriptPubKey: OP_2 PUSH32 <merkle_root>
        let p2mr_spk = tree.p2mr_script_pubkey();
        assert_eq!(p2mr_spk.len(), 34);
        assert_eq!(p2mr_spk[0], 0x52);
        assert_eq!(p2mr_spk[1], 0x20);
        assert_eq!(&p2mr_spk[2..], &tree.root());

        // 2. P2MR control block saves 32 bytes vs BIP-341 NUMS control block
        let nums_ctrl = tree.nums_control_block(0);
        let p2mr_ctrl = tree.p2mr_control_block(0);
        assert_eq!(nums_ctrl.len(), 65);
        assert_eq!(p2mr_ctrl.len(), 33);
        assert_eq!(&nums_ctrl[1..33], &BIP341_NUMS_POINT);

        // 3. Quantum safety classification
        assert!(!TapTree::is_quantum_safe_mode(&TaprootSpendMode::Bip341KeyPath {
            internal_key: [0x11; 32],
        }));
        assert!(TapTree::is_quantum_safe_mode(&TaprootSpendMode::Bip341NumsBurn));
        assert!(TapTree::is_quantum_safe_mode(&TaprootSpendMode::Bip360P2mr));
    }
}
