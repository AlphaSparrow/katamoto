pub mod bisection;
pub mod constraints;
pub mod dsl;
pub mod quotient;
pub mod taptree_compiler;
pub mod trace;

pub use bisection::{
    BisectionState, BitVm2DisputeGraph, BitVm3CutAndChoose, DisputeResolutionScript,
    WotsDisputeResolution,
};
pub use constraints::{
    BoundaryConstraint, FibonacciTransition, GrandProductPermutation, GrandProductStep,
    LogUpScript, LogUpStep, LogUpTable, MemoryAccessRecord, MemoryConsistencyVerifier,
    MemoryLogUpStep, MultiTableLogUpStep, RegisterAccessRecord, RegisterPermutationArgument,
};
pub use dsl::{
    constant, curr, next, AirDslError, AirSystem, BitwiseOpsGadget, Blake3RoundGadget, Cell,
    Expr, RangeCheck16Gadget, RangeCheck8Gadget, Sha256RoundGadget, VectorizedRangeCheck16Gadget,
};
pub use quotient::{OodQuotientScript, OodQuotientStep};
pub use taptree_compiler::{
    CircleStarkTapTreeCompiler, LeafTelemetry, PartitioningTelemetry, StarkTapTreeCompiler,
};
pub use trace::ExecutionTrace;

#[cfg(test)]
mod tests {
    use super::*;
    use katamoto_field::M31;
    use katamoto_script::{OutPoint, ScriptBuilder, TestMempoolAccept, Vm};

    #[test]
    fn test_fibonacci_trace_and_merkle_commitment() {
        let trace = ExecutionTrace::generate_fibonacci(16, 1, 1);
        assert_eq!(trace.length, 16);
        assert_eq!(trace.num_columns, 1);

        // F_0 = 1, F_1 = 1, F_2 = 2, F_3 = 3, F_4 = 5, F_5 = 8, F_6 = 13, ...
        let col = &trace.columns[0];
        assert_eq!(col[0].value(), 1);
        assert_eq!(col[1].value(), 1);
        assert_eq!(col[2].value(), 2);
        assert_eq!(col[3].value(), 3);
        assert_eq!(col[4].value(), 5);
        assert_eq!(col[5].value(), 8);
        assert_eq!(col[6].value(), 13);
        assert_eq!(col[15].value(), 987);

        // Merkle tree commitment
        let tree = trace.commit_merkle();
        assert_eq!(tree.depth(), 4);
        assert_ne!(tree.root(), [0u8; 32]);
    }

    #[test]
    fn test_boundary_constraint_script_verification() {
        let initial_val = M31::new(1);
        let mut builder = ScriptBuilder::new();
        BoundaryConstraint::emit_verifier(&mut builder, initial_val);

        let witness = BoundaryConstraint::create_witness(initial_val);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Boundary script failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_fibonacci_transition_constraint_script_verification() {
        let f_curr = M31::new(5);
        let f_next1 = M31::new(8);
        let f_next2 = M31::new(13); // 5 + 8 = 13

        let mut builder = ScriptBuilder::new();
        FibonacciTransition::emit_verifier(&mut builder);

        let witness = FibonacciTransition::create_witness(f_curr, f_next1, f_next2);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Transition script failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_ood_quotient_script_verification() {
        let z = M31::new(100);
        let z_init = M31::new(1);
        let v0 = M31::new(1);
        let v1 = M31::new(1);
        let v2 = M31::new(2);
        let expected_init = M31::new(1);
        let zh_z = M31::new(50);
        let alpha = M31::new(7);

        let step = OodQuotientStep::new(z, z_init, v0, v1, v2, expected_init, zh_z, alpha);
        let (lhs, t1, t2) = step.decompose();
        assert_eq!(lhs, t1 + t2);

        let mut builder = ScriptBuilder::new();
        OodQuotientScript::emit_verifier(&mut builder);

        let witness = OodQuotientScript::create_witness(lhs, t1, t2);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("OOD quotient script failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_end_to_end_stark_taptree_compilation_and_spend() {
        let trace = ExecutionTrace::generate_fibonacci(16, 1, 1);
        let num_queries = 2;
        let (tap_tree, spends) = StarkTapTreeCompiler::compile_fibonacci_stark(&trace, num_queries);

        // TapTree contains: Leaf 0 (Boundary), Leaf 1 (OOD), Leaf 2 (Transcript), Leaf 3..4 (FRI Queries)
        assert_eq!(tap_tree.leaves.len(), 3 + num_queries);
        assert_eq!(spends.len(), 3 + num_queries);

        // Execute every single leaf in the TapTree with its witness on the Bitcoin Script VM
        for (idx, spend) in spends.iter().enumerate() {
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            let ok = vm
                .execute(&spend.leaf_script)
                .unwrap_or_else(|e| panic!("Leaf {} ({}) failed: {:?}", idx, spend.leaf_name, e));
            assert!(ok, "Leaf {} returned false", spend.leaf_name);
            assert_eq!(vm.stack().last().unwrap(), &[1]);

            // Ensure every leaf script size is small and lightweight
            assert!(
                spend.leaf_script.len() < 520,
                "Leaf {} script size {} exceeded 520 bytes!",
                spend.leaf_name,
                spend.leaf_script.len()
            );

            // Build Bitcoin transaction spending this leaf
            let funding_outpoint = OutPoint::new([0x99u8; 32], idx as u32);
            let dummy_p2tr_key = [0x77u8; 32];
            let tx = StarkTapTreeCompiler::build_broadcast_tx(
                spend,
                funding_outpoint,
                &dummy_p2tr_key,
                100_000,
            );

            // Validate consensus rules (weight <= 400k WU, items <= 520 bytes, stack depth <= 1000)
            assert!(tx.validate_consensus_limits().is_ok());

            let raw_hex = tx.to_hex();
            assert!(!raw_hex.is_empty());
            let rpc = TestMempoolAccept::format_rpc_request(&raw_hex);
            assert!(rpc.contains("testmempoolaccept"));
        }

        println!(
            "End-to-End STARK TapTree Verified: {} leaves, Tree Root 0x{}",
            tap_tree.leaves.len(),
            hex::encode(tap_tree.root())
        );
    }

    #[test]
    fn test_generalized_air_dsl_and_multi_column_trace() {
        // Multi-column computation:
        // Col 0: counter (0, 1, 2, 3...)
        // Col 1: doubling (1, 2, 4, 8...)
        // Col 2: sum accumulator (Col0 + Col1)
        let n = 8;
        let mut col0 = Vec::with_capacity(n);
        let mut col1 = Vec::with_capacity(n);
        let mut col2 = Vec::with_capacity(n);

        let mut c0 = M31::new(0);
        let mut c1 = M31::new(1);
        for _ in 0..n {
            col0.push(c0);
            col1.push(c1);
            col2.push(c0 + c1);
            c0 = c0 + M31::ONE;
            c1 = c1 * M31::new(2);
        }

        let trace = ExecutionTrace::new(vec![col0, col1, col2]);

        // Define AIR constraints using fluent DSL
        let mut air = AirSystem::new(3);

        // Constraint 1: Counter transition: next(0) == curr(0) + 1
        air.assert_eq(next(0), curr(0) + constant(1));

        // Constraint 2: Doubling transition: next(1) == curr(1) * 2
        air.assert_eq(next(1), curr(1) * constant(2));

        // Constraint 3: Accumulator relation: curr(2) == curr(0) + curr(1)
        air.assert_eq(curr(2), curr(0) + curr(1));

        // Boundary constraint: Col 0 starts at 0, Col 1 starts at 1
        air.assert_boundary(0, 0, M31::ZERO);
        air.assert_boundary(1, 0, M31::ONE);

        // Verify that the trace satisfies the declared AIR
        let res = air.verify_trace(&trace);
        assert!(res.is_ok(), "Trace must satisfy AIR constraints");

        // Verify Bitcoin Script verifier for linear transition
        let mut builder = ScriptBuilder::new();
        AirSystem::emit_linear_transition_verifier(&mut builder);

        let witness = AirSystem::create_linear_witness(trace.columns[0][3], trace.columns[1][3], trace.columns[2][3]);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("AIR transition script failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_air_dsl_degree_and_optimization() {
        let mut air = AirSystem::new(2);

        // Degree 1 constraint
        air.assert_eq(next(0), curr(0) + constant(5));

        // Degree 2 constraint (quadratic term)
        air.assert_eq(next(1), curr(1) * curr(0));

        // Redundant dead constraint: curr(0) - curr(0) == 0
        air.assert_zero(curr(0) - curr(0));

        // Redundant zero additions: curr(1) + 0 == next(1) * 1
        air.assert_eq(curr(1) + constant(0), next(1) * constant(1));

        assert_eq!(air.max_constraint_degree(), 2);
        assert_eq!(air.transition_constraints.len(), 4);

        // Optimize constraints
        let removed = air.optimize_constraints();
        assert_eq!(removed, 1, "Dead constraint should be eliminated");
        assert_eq!(air.transition_constraints.len(), 3);
    }

    #[test]
    fn test_circle_stark_taptree_compilation_and_telemetry() {
        let trace = ExecutionTrace::generate_fibonacci(16, 1, 1);
        let num_circle_fri_queries = 2;

        let (tap_tree, spends, telemetry) =
            CircleStarkTapTreeCompiler::compile_circle_stark(&trace, num_circle_fri_queries);

        // Expect: boundary (1) + transition (1) + transcript (1) + batch merkle (1) + circle fri folds (2) = 6 leaves
        assert_eq!(tap_tree.leaves.len(), 6);
        assert_eq!(spends.len(), 6);
        assert_eq!(telemetry.total_leaves, 6);
        assert!(telemetry.conforms_to_consensus);
        assert!(telemetry.max_script_bytes <= 520, "Scripts must be <= 520 bytes");

        println!(
            "\nPartitioning Telemetry: {} leaves, max script: {} B, avg: {:.1} B",
            telemetry.total_leaves, telemetry.max_script_bytes, telemetry.avg_script_bytes
        );

        // Execute every single leaf on Bitcoin Script VM
        for (i, spend) in spends.iter().enumerate() {
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            let ok = vm
                .execute(&spend.leaf_script)
                .unwrap_or_else(|e| panic!("Leaf {} ({}) failed: {:?}", i, spend.leaf_name, e));
            assert!(ok, "Leaf {} evaluation returned false", spend.leaf_name);
            assert_eq!(vm.stack().last().unwrap(), &[1]);

            // Validate Bitcoin spending transaction consensus rules
            let funding_outpoint = OutPoint::new([0x33u8; 32], i as u32);
            let dummy_p2tr_key = [0x55u8; 32];
            let tx = CircleStarkTapTreeCompiler::build_broadcast_tx(
                spend,
                funding_outpoint,
                &dummy_p2tr_key,
                100_000,
            );
            assert!(tx.validate_consensus_limits().is_ok());
        }
    }

    #[test]
    fn test_circle_stark_4to1_skip_folding_taptree_compilation() {
        let trace = ExecutionTrace::generate_fibonacci(16, 1, 1);
        let num_circle_fri_queries = 4;

        // Compile with 4-to-1 skip-folding
        let (tap_tree, spends, telemetry) =
            CircleStarkTapTreeCompiler::compile_circle_stark_with_arity(&trace, num_circle_fri_queries, true);

        // Expect: boundary (1) + transition (1) + transcript (1) + batch merkle (1) + 4-to-1 skip folds (2) = 6 leaves
        // (Standard 2-to-1 would produce 8 leaves: 4 folds + 4 overhead)
        assert_eq!(tap_tree.leaves.len(), 6);
        assert_eq!(spends.len(), 6);
        assert_eq!(telemetry.total_leaves, 6);
        assert!(telemetry.conforms_to_consensus);

        // Execute every single leaf spend in the VM to verify correctness
        for spend in &spends {
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            let ok = vm
                .execute(&spend.leaf_script)
                .unwrap_or_else(|e| panic!("Leaf '{}' execution failed: {:?}", spend.leaf_name, e));
            assert!(ok, "Leaf '{}' did not evaluate to true", spend.leaf_name);
            assert_eq!(vm.stack().last().unwrap(), &[1]);
        }
    }

    #[test]
    fn test_optimistic_bisection_dispute_game() {
        // Step 0: F_0 = 1, F_1 = 1
        // Step 1: F_1 = 1, F_2 = 2
        // Step 2: F_2 = 2, F_3 = 3 (Prover falsely claims 999!)
        let curr = M31::new(2);
        let prev = M31::new(1);
        let fraudulent_claim = M31::new(999); // Valid would be 1 + 2 = 3

        let (_tree, spend) =
            DisputeResolutionScript::compile_dispute_taptree(fraudulent_claim, curr, prev);

        // Execute the dispute leaf on the VM
        let mut vm = Vm::with_witness(spend.witness_items.clone());
        let ok = vm.execute(&spend.leaf_script).expect("Dispute verification failed");
        assert!(ok, "Fraud proof must return true when prover submitted false claim");
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        // Build the slash transaction paying the challenger
        let dispute_bond_outpoint = OutPoint::new([0xdd; 32], 0);
        let challenger_p2tr_key = [0x99; 32];
        let tx = DisputeResolutionScript::build_challenge_tx(
            &spend,
            dispute_bond_outpoint,
            &challenger_p2tr_key,
            1_000_000, // 0.01 BTC slashed bond
        );

        assert!(tx.validate_consensus_limits().is_ok());
        assert!(!tx.to_hex().is_empty());
        println!("Optimistic Fraud Proof TxID: {}", tx.txid());
    }

    #[test]
    fn test_spend_profiling_and_split_ood_leaves() {
        let trace = ExecutionTrace::generate_fibonacci(16, 1, 1);
        let (_tree, spends) = StarkTapTreeCompiler::compile_fibonacci_stark(&trace, 1);

        for spend in &spends {
            let profile = StarkTapTreeCompiler::profile_spend(spend).unwrap();
            assert!(profile.is_valid);
            assert!(!profile.near_stack_limit);
            assert!(profile.stats.max_combined_stack_depth < 900);
            assert!(profile.element_size_compliant);
        }

        // Test split OOD leaves
        let z = M31::new(1234567);
        let z_init = M31::ONE;
        let v0 = trace.columns[0][0];
        let v1 = trace.columns[0][1];
        let v2 = trace.columns[0][2];
        let zh_z = M31::new(987654);
        let alpha = M31::new(55555);
        let step = OodQuotientStep::new(z, z_init, v0, v1, v2, v0, zh_z, alpha);

        let (split_leaves, split_witnesses) = StarkTapTreeCompiler::compile_split_ood_leaves(&step);
        assert_eq!(split_leaves.len(), 2);
        assert_eq!(split_witnesses.len(), 2);

        for (leaf, wit) in split_leaves.iter().zip(split_witnesses.iter()) {
            let mut vm = Vm::with_witness(wit.clone());
            let ok = vm.execute(&leaf.script).unwrap();
            assert!(ok);
            let profile = vm.profile();
            assert!(profile.stats.max_combined_stack_depth < 100);
        }
    }

    #[test]
    fn test_bitvm2_end_to_end_dispute_graph() {
        let operator_key = [0x11u8; 32];
        let challenger_key = [0x22u8; 32];
        let bond = 100_000_000u64; // 1 BTC
        let state_commitment = [0x55u8; 32];

        let dispute_graph = BitVm2DisputeGraph::new(
            operator_key,
            challenger_key,
            bond,
            144, // 1 day dispute window
            state_commitment,
        );

        // 1. Operator deposits bond via AssertTx
        let funding_outpoint = OutPoint::new([0xaa; 32], 0);
        let (assert_tx, assert_tree) = dispute_graph.build_assert_tx(funding_outpoint);
        assert!(assert_tx.validate_consensus_limits().is_ok());
        let assert_txid = assert_tx.txid();
        assert_eq!(assert_txid.len(), 64);

        // 2. Challenger challenges contested step 5 via ChallengeTx
        let assert_outpoint = OutPoint::new([0xbb; 32], 0);
        let mock_challenger_sig = [0x77u8; 64];
        let (challenge_tx, _spend) = dispute_graph.build_challenge_tx(
            &assert_tree,
            assert_outpoint.clone(),
            5,
            mock_challenger_sig,
        );
        assert!(challenge_tx.validate_consensus_limits().is_ok());

        // 3. Challenger executes DisproveTx using compiled fraud leaf spend
        let fraud_step_prev = M31::new(1);
        let fraud_step_curr = M31::new(2);
        let fraud_claim = M31::new(999); // Invalid (1 + 2 = 3)
        let (_dispute_tree, fraud_spend) = DisputeResolutionScript::compile_dispute_taptree(
            fraud_claim,
            fraud_step_curr,
            fraud_step_prev,
        );
        let challenge_outpoint = OutPoint::new([0xcc; 32], 0);
        let disprove_tx = dispute_graph.build_disprove_tx(
            challenge_outpoint,
            &fraud_spend,
            &challenger_key,
        );
        assert!(disprove_tx.validate_consensus_limits().is_ok());

        // 4. Operator timeout reclaim if no challenge occurs
        let mock_operator_sig = [0x88u8; 64];
        let timeout_tx = dispute_graph.build_timeout_resolve_tx(
            &assert_tree,
            assert_outpoint,
            mock_operator_sig,
            &operator_key,
        );
        assert!(timeout_tx.validate_consensus_limits().is_ok());
        assert_eq!(timeout_tx.inputs[0].sequence, 144);
    }

    #[test]
    fn test_logup_lookup_argument_qm31_transition() {
        use katamoto_field::QM31;

        // Challenge gamma in QM31
        let gamma = QM31::from_u32(1000, 2000, 3000, 4000);
        let prev_accum = QM31::from_u32(10, 20, 30, 40);

        let input_val = M31::new(42);
        let table_val = M31::new(42);
        let multiplicity = M31::new(1); // 1 input matches 1 table entry

        let step = LogUpStep::new(prev_accum, input_val, table_val, multiplicity, gamma);
        let (lhs, rhs) = step.decompose();
        assert_eq!(lhs, rhs, "LogUp polynomial relation LHS == RHS must hold");

        let mut builder = ScriptBuilder::new();
        LogUpScript::emit_qm31_verifier(&mut builder);

        let witness = LogUpScript::create_qm31_witness(lhs, rhs);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("LogUp verification should succeed");
        assert!(ok);
    }

    #[test]
    fn test_multi_table_logup_argument_verification() {
        use katamoto_field::QM31;

        let gamma = QM31::from_u32(1111, 2222, 3333, 4444);
        let beta = QM31::from_u32(555, 666, 777, 888);
        let prev_accum = QM31::from_u32(50, 60, 70, 80);

        // Table 1: Opcode table (ID = 1, val = 10, mult = 2)
        // Table 2: Range table (ID = 2, val = 255, mult = 3)
        let step = MultiTableLogUpStep::new(
            prev_accum,
            M31::new(1),
            M31::new(10),
            M31::new(2),
            M31::new(2),
            M31::new(255),
            M31::new(3),
            gamma,
            beta,
        );

        let (lhs, rhs) = step.decompose();
        assert_eq!(lhs, rhs, "Multi-table LogUp relation LHS == RHS must hold");

        // Execute on Bitcoin Script VM
        let mut builder = ScriptBuilder::new();
        LogUpScript::emit_qm31_verifier(&mut builder);

        let witness = LogUpScript::create_qm31_witness(lhs, rhs);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Multi-table LogUp VM verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_prebuilt_range_checks_8_and_16() {
        // 8-bit range check
        let mut b8 = ScriptBuilder::new();
        RangeCheck8Gadget::emit_verifier(&mut b8);
        let wit8 = RangeCheck8Gadget::create_witness(200);
        let mut vm8 = Vm::with_witness(wit8);
        assert!(vm8.execute(b8.as_bytes()).unwrap());

        // 16-bit range check with limb decomposition
        let mut b16 = ScriptBuilder::new();
        RangeCheck16Gadget::emit_verifier(&mut b16);
        let val16 = 50000u16; // 50000 = 80 + 256 * 195
        let wit16 = RangeCheck16Gadget::create_witness(val16);
        let mut vm16 = Vm::with_witness(wit16);
        assert!(vm16.execute(b16.as_bytes()).unwrap());
    }

    #[test]
    fn test_vectorized_range_check_16_gadget_valid_and_rejections() {
        // 1. Valid batch of 4 16-bit integers
        let values = vec![0x0000u16, 0x00ff, 0x1234, 0xffff];
        let mut builder = ScriptBuilder::new();
        VectorizedRangeCheck16Gadget::emit_verifier(&mut builder, values.len());

        let witness = VectorizedRangeCheck16Gadget::create_witness(&values);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Vectorized range check must succeed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        // 2. Single element verification
        let single_val = vec![4242u16];
        let mut single_builder = ScriptBuilder::new();
        VectorizedRangeCheck16Gadget::emit_verifier(&mut single_builder, 1);
        let single_wit = VectorizedRangeCheck16Gadget::create_witness(&single_val);
        let mut single_vm = Vm::with_witness(single_wit);
        assert!(single_vm.execute(single_builder.as_bytes()).unwrap());

        // 3. Adversary tampered packed commitment
        let mut tampered_witness = VectorizedRangeCheck16Gadget::create_witness(&values);
        tampered_witness[0][0] ^= 0x01; // flip 1 bit in expected packed
        let mut bad_vm = Vm::with_witness(tampered_witness);
        assert!(bad_vm.execute(builder.as_bytes()).is_err());

        // 4. Adversary out-of-range low limb (lo = 300)
        let mut oob_witness = VectorizedRangeCheck16Gadget::create_witness(&values);
        let n = oob_witness.len();
        oob_witness[n - 2] = katamoto_script::builder::encode_num(300);
        let mut oob_vm = Vm::with_witness(oob_witness);
        assert!(oob_vm.execute(builder.as_bytes()).is_err());

        // 5. Adversary invalid chunk length (3 bytes instead of 2)
        let mut bad_len_witness = VectorizedRangeCheck16Gadget::create_witness(&values);
        bad_len_witness[1].push(0x00); // 3 bytes
        let mut bad_len_vm = Vm::with_witness(bad_len_witness);
        assert!(bad_len_vm.execute(builder.as_bytes()).is_err());
    }

    #[test]
    fn test_prebuilt_bitwise_gadgets() {
        // 8-bit XOR: 0x5a ^ 0x3c == 0x66 (90 ^ 60 == 102)
        let a = 90u8;
        let b = 60u8;
        let xor_res = a ^ b;
        let mut b_xor = ScriptBuilder::new();
        BitwiseOpsGadget::emit_xor_verifier(&mut b_xor, a, b, xor_res);
        let wit_xor = BitwiseOpsGadget::create_witness(a, b, xor_res);
        let mut vm_xor = Vm::with_witness(wit_xor);
        assert!(vm_xor.execute(b_xor.as_bytes()).unwrap());

        // 8-bit AND: 90 & 60 == 24
        let and_res = a & b;
        let mut b_and = ScriptBuilder::new();
        BitwiseOpsGadget::emit_and_verifier(&mut b_and, a, b, and_res);
        let wit_and = BitwiseOpsGadget::create_witness(a, b, and_res);
        let mut vm_and = Vm::with_witness(wit_and);
        assert!(vm_and.execute(b_and.as_bytes()).unwrap());
    }

    #[test]
    fn test_prebuilt_sha256_and_blake3_round_gadgets() {
        // SHA-256 round
        let initial_state = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ];
        let k0 = 0x428a2f98;
        let w0 = 0x80000000;
        let next_state = Sha256RoundGadget::round_step(initial_state, k0, w0);

        let mut b_sha = ScriptBuilder::new();
        Sha256RoundGadget::emit_verifier(&mut b_sha);
        let wit_sha = Sha256RoundGadget::create_witness(next_state[0], next_state[4]);
        let mut vm_sha = Vm::with_witness(wit_sha);
        assert!(vm_sha.execute(b_sha.as_bytes()).unwrap());

        // Blake3 G function round
        let (a, b, c, d) = Blake3RoundGadget::g(10, 20, 30, 40, 50, 60);
        let mut b_blake = ScriptBuilder::new();
        Blake3RoundGadget::emit_verifier(&mut b_blake);
        let wit_blake = Blake3RoundGadget::create_witness((a, b, c, d));
        let mut vm_blake = Vm::with_witness(wit_blake);
        assert!(vm_blake.execute(b_blake.as_bytes()).unwrap());
    }

    #[test]
    fn test_wots_mainnet_fraud_proof_dispute_verification() {
        use katamoto_script::ots::WotsM31Commitment;

        let seed = [0x77u8; 32];
        let tag = b"BITVM_DISPUTE_STEP_3";
        let (sk, pk) = WotsM31Commitment::keygen(&seed, tag);

        // State transition: prev = 5, curr = 8.
        // Expected valid next = (8 + 5) = 13.
        // Malicious prover claims next = 999!
        let prev = 5u32;
        let curr = 8u32;
        let fraudulent_claimed = 999u32;

        // Prover signs fraudulent claim with W-OTS
        let sig = WotsM31Commitment::sign(&sk, fraudulent_claimed);
        assert!(WotsM31Commitment::verify(&pk, fraudulent_claimed, &sig));

        // Build fraud verifier script (Zero OP_CAT!)
        let mut builder = ScriptBuilder::new();
        WotsDisputeResolution::emit_wots_fraud_verifier(&mut builder, &pk, fraudulent_claimed);

        let witness = WotsDisputeResolution::create_wots_fraud_witness(&sig, fraudulent_claimed, curr, prev);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Dispute verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        println!(
            "W-OTS BitVM Fraud Proof Verified: Script Size={} B, Ops={}, Stack Depth={}",
            builder.len(),
            builder.opcode_count(),
            vm.stats().max_stack_depth
        );
    }

    #[test]
    fn test_bitvm3_cut_and_choose_one_round_slashing() {
        let op_pk = [0x11u8; 32];
        let chal_pk = [0x22u8; 32];
        let checkpoints = vec![[0x01u8; 32], [0x02u8; 32], [0x03u8; 32], [0x04u8; 32]];
        let bond = 100_000_000u64;
        let timelock = 144u32;

        let bitvm3 = BitVm3CutAndChoose::new(op_pk, chal_pk, checkpoints, bond, timelock);
        assert_eq!(bitvm3.transition_count(), 3);

        let funding_outpoint = OutPoint::new([0xaa; 32], 0);
        let (assert_tx, tree) = bitvm3.build_assert_tx(funding_outpoint);

        // TapTree has 3 fraud leaves (steps 0, 1, 2) + 1 timeout leaf
        assert_eq!(tree.leaves.len(), 4);
        assert_eq!(assert_tx.outputs.len(), 1);
        assert_eq!(assert_tx.outputs[0].value, bond);

        // Simulate operator committing fraud at transition step 1:
        // Transition 1: prev = 1, curr = 2. Expected next = 3.
        // Fraudulent claim: 999.
        let prev = M31::new(1);
        let curr = M31::new(2);
        let fraudulent_next = M31::new(999);
        let chal_sig = [0x33u8; 64];

        let spend = bitvm3.create_slashing_spend(&tree, 1, chal_sig, fraudulent_next, curr, prev);
        assert_eq!(spend.leaf_name, "bitvm3_fraud_step_1");

        // Verify fraud leaf execution in Tapscript VM
        let mut vm = Vm::with_witness(spend.witness_items.clone());
        let ok = vm.execute(&spend.leaf_script).expect("BitVM3 fraud leaf spend failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        // Build 1-round slashing transaction
        let assert_outpoint = OutPoint::new(assert_tx.txid_bytes(), 0);
        let chal_dest = [0x99u8; 32];
        let slash_tx = bitvm3.build_slashing_tx(assert_outpoint.clone(), &spend, &chal_dest);

        assert_eq!(slash_tx.inputs.len(), 1);
        assert_eq!(slash_tx.outputs.len(), 1);
        assert_eq!(slash_tx.outputs[0].value, bond);
        assert_eq!(slash_tx.inputs[0].previous_output, assert_outpoint);
    }

    #[test]
    fn test_memory_consistency_read_after_write_script_and_rules() {
        // Valid case 1: Write at addr 100, cycle 1 -> Read at addr 100, cycle 5 with matching value
        let write_rec = MemoryAccessRecord::new(1, 100, 42, true);
        let read_rec = MemoryAccessRecord::new(5, 100, 42, false);
        assert!(MemoryConsistencyVerifier::verify_transition(&write_rec, &read_rec));

        let mut builder = ScriptBuilder::new();
        MemoryConsistencyVerifier::emit_verifier(&mut builder);

        let witness = MemoryConsistencyVerifier::create_witness(&write_rec, &read_rec);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Valid read-after-write execution failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        // Invalid case 2: Read with corrupted value
        let corrupted_read = MemoryAccessRecord::new(5, 100, 999, false);
        assert!(!MemoryConsistencyVerifier::verify_transition(&write_rec, &corrupted_read));

        let bad_witness = MemoryConsistencyVerifier::create_witness(&write_rec, &corrupted_read);
        let mut vm_bad = Vm::with_witness(bad_witness);
        let res = vm_bad.execute(builder.as_bytes());
        assert!(res.is_err(), "Corrupted read should fail verification");

        // Valid case 3: Address transition to higher address (sorted trace)
        let next_addr_rec = MemoryAccessRecord::new(2, 101, 77, true);
        assert!(MemoryConsistencyVerifier::verify_transition(&read_rec, &next_addr_rec));

        let addr_witness = MemoryConsistencyVerifier::create_witness(&read_rec, &next_addr_rec);
        let mut vm_addr = Vm::with_witness(addr_witness);
        let ok_addr = vm_addr.execute(builder.as_bytes()).expect("Address progression execution failed");
        assert!(ok_addr);
        assert_eq!(vm_addr.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_memory_logup_step_algebraic_decomposition() {
        let rec = MemoryAccessRecord::new(10, 0x1000, 12345, true);
        let gamma = katamoto_field::QM31::from_u32(100, 200, 300, 400);
        let beta = katamoto_field::QM31::from_u32(5, 6, 7, 8);
        let prev_accum = katamoto_field::QM31::ZERO;
        let multiplicity = M31::new(1);

        let step = MemoryLogUpStep::new(prev_accum, rec, multiplicity, gamma, beta);
        let (lhs, rhs) = step.decompose();
        assert_eq!(lhs, rhs);
    }

    #[test]
    fn test_register_permutation_telescoping_sum_and_x0_invariant() {
        // x0 invariant: x0 must always remain 0
        let valid_x0 = RegisterAccessRecord::new(1, 0, 0, 0);
        assert!(RegisterPermutationArgument::verify_x0_invariant(&valid_x0));

        let invalid_x0 = RegisterAccessRecord::new(1, 0, 0, 99);
        assert!(!RegisterPermutationArgument::verify_x0_invariant(&invalid_x0));

        let mut builder = ScriptBuilder::new();
        RegisterPermutationArgument::emit_x0_invariant_verifier(&mut builder);

        let wit_valid = RegisterPermutationArgument::create_x0_witness(&valid_x0);
        let mut vm = Vm::with_witness(wit_valid);
        let ok = vm.execute(builder.as_bytes()).expect("x0 invariant execution failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        // Telescoping sum cancellation over QM31:
        let records = vec![
            RegisterAccessRecord::new(1, 1, 0, 50),
            RegisterAccessRecord::new(2, 2, 0, 100),
            RegisterAccessRecord::new(3, 3, 0, 150),
        ];
        let gamma = katamoto_field::QM31::from_u32(123456, 789012, 345678, 901234);
        let beta = katamoto_field::QM31::from_u32(11, 22, 33, 44);

        let sum = RegisterPermutationArgument::compute_telescoping_sum(&records, gamma, beta);
        assert_eq!(sum, katamoto_field::QM31::ZERO);
    }

    #[test]
    fn test_grand_product_permutation_argument_and_vm() {
        let source = vec![M31::new(10), M31::new(20), M31::new(30), M31::new(40)];
        // Permutation: sigma = [2, 0, 3, 1], so target[i] = source[sigma[i]]
        let sigma = vec![2, 0, 3, 1];
        let target: Vec<M31> = sigma.iter().map(|&idx| source[idx]).collect();

        let beta = katamoto_field::QM31::from_u32(7, 13, 19, 23);
        let gamma = katamoto_field::QM31::from_u32(101, 202, 303, 404);

        let steps = GrandProductPermutation::compute_trace(&source, &target, &sigma, beta, gamma);
        assert!(GrandProductPermutation::verify_terminal(&steps));

        // Verify each linearized QM31 step in Tapscript VM
        let mut builder = ScriptBuilder::new();
        LogUpScript::emit_qm31_verifier(&mut builder);

        for step in &steps {
            let (lhs, rhs) = step.decompose();
            assert_eq!(lhs, rhs);
            let wit = LogUpScript::create_qm31_witness(lhs, rhs);
            let mut vm = Vm::with_witness(wit);
            let ok = vm.execute(builder.as_bytes()).expect("GrandProduct QM31 check failed");
            assert!(ok);
        }

        // Tampered target element must break terminal Z_N == 1
        let mut bad_target = target.clone();
        bad_target[1] = M31::new(9999);
        let bad_steps =
            GrandProductPermutation::compute_trace(&source, &bad_target, &sigma, beta, gamma);
        assert!(!GrandProductPermutation::verify_terminal(&bad_steps));
    }
}

