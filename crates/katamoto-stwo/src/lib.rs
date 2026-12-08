pub mod channel;
pub mod compiler;
pub mod header_verifier;
pub mod proof;
pub mod quantum_escape;
pub mod recursive_verifier;
pub mod riscv;

pub use header_verifier::{
    BitcoinHeader, DifficultyRetargeter, HeaderChain, HeaderDisputeCompiler, HeaderScript, U256,
    DIFFICULTY_ADJUSTMENT_INTERVAL, MAX_FUTURE_BLOCK_TIME, MAX_TIMESPAN, MEDIAN_TIME_SPAN,
    MIN_TIMESPAN, POW_LIMIT_NBITS, POW_TARGET_SPACING, POW_TARGET_TIMESPAN,
};

pub use channel::{StwoChannel, StwoChannelScript, STWO_CHANNEL_INIT_SEED};
pub use compiler::{
    DualBackendCompiler, DualBackendSpendPackage, FoldingArity, SettlementMetrics,
    StwoTapTreeCompiler, StwoTapTreeSpendPackage, StwoTelemetry, VerificationBackend,
};
pub use proof::{StwoFriProof, StwoFriQuery, StwoOodEvaluations, StwoProof, StwoProofError};
pub use quantum_escape::{QuantumEscapeCompiler, QuantumEscapePackage, QuantumEscapeStatement};
pub use recursive_verifier::{
    AggregatedRecursiveProof, CanonicalRecursiveProof, CanonicalRecursiveTapTree,
    CompressedCanonicalTapTree, RecursiveDisputeCompiler, RecursiveVerifierConfig,
    TwoLevelBisectionDispute,
};
pub use riscv::{RiscvOpcode, RiscvScript, RiscvStatement, RiscvStep};

#[cfg(test)]
mod tests {
    use super::*;
    use katamoto_field::{qm31::QM31, M31};
    use katamoto_fri::batch_merkle::{MixedBatchMerkleTree, MixedColumn};
    use katamoto_fri::merkle::MerkleProof;
    use katamoto_script::Vm;

    #[test]
    fn test_stwo_channel_fiat_shamir_and_pow() {
        let mut channel = StwoChannel::default();
        let digest = [0x5au8; 32];
        channel.mix_digest(&digest);

        // Draw M31 challenge
        let (felt, _, _) = channel.draw_felt();
        assert!(felt.value() < (1 << 31) - 1);

        // Draw QM31 challenge
        let qm31 = channel.draw_qm31();
        assert!(qm31.c0.a.value() < (1 << 31) - 1);

        // Draw Circle Point
        let (x, y) = channel.draw_random_circle_point();
        // Check on-curve over QM31: x^2 + y^2 == 1
        let one = QM31::ONE;
        let diff = (x * x) + (y * y) - one;
        assert_eq!(diff, QM31::ZERO);

        // Test PoW grinding and verification
        let pow_bits = 8;
        let nonce = channel.grind_pow(pow_bits);
        assert!(channel.check_pow(nonce, pow_bits));
    }

    #[test]
    fn test_riscv_instruction_step_verification_in_vm() {
        use katamoto_script::ScriptBuilder;

        // 1. Test ADD instruction: x3 = x1 + x2 (10 + 25 = 35), PC: 0x1000 -> 0x1004
        let add_step = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1004,
            opcode: RiscvOpcode::Add,
            rs1_val: 10,
            rs2_val: 25,
            rd_val: 35,
            imm: 0,
        };
        assert!(add_step.is_valid());

        let mut b_add = ScriptBuilder::new();
        RiscvScript::emit_add_step_verifier(&mut b_add);
        let wit_add = RiscvScript::create_add_witness(&add_step);

        let mut vm_add = Vm::with_witness(wit_add);
        let ok_add = vm_add.execute(b_add.as_bytes()).expect("RISC-V ADD step failed");
        assert!(ok_add);
        assert_eq!(vm_add.stack().last().unwrap(), &[1]);

        // 2. Test JAL instruction: PC: 0x2000 -> 0x2020 (imm = 32), rd = 0x2004
        let jal_step = RiscvStep {
            pc_curr: 0x2000,
            pc_next: 0x2020,
            opcode: RiscvOpcode::Jal,
            rs1_val: 0,
            rs2_val: 0,
            rd_val: 0x2004,
            imm: 32,
        };
        assert!(jal_step.is_valid());

        let mut b_jal = ScriptBuilder::new();
        RiscvScript::emit_jal_step_verifier(&mut b_jal);
        let wit_jal = RiscvScript::create_jal_witness(&jal_step);

        let mut vm_jal = Vm::with_witness(wit_jal);
        let ok_jal = vm_jal.execute(b_jal.as_bytes()).expect("RISC-V JAL step failed");
        assert!(ok_jal);
        assert_eq!(vm_jal.stack().last().unwrap(), &[1]);

        // 3. Test SUB instruction: x3 = x1 - x2 (50 - 20 = 30), PC: 0x1000 -> 0x1004
        let sub_step = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1004,
            opcode: RiscvOpcode::Sub,
            rs1_val: 50,
            rs2_val: 20,
            rd_val: 30,
            imm: 0,
        };
        assert!(sub_step.is_valid());

        let mut b_sub = ScriptBuilder::new();
        RiscvScript::emit_sub_step_verifier(&mut b_sub);
        let wit_sub = RiscvScript::create_sub_witness(&sub_step);

        let mut vm_sub = Vm::with_witness(wit_sub);
        let ok_sub = vm_sub.execute(b_sub.as_bytes()).expect("RISC-V SUB step failed");
        assert!(ok_sub);
        assert_eq!(vm_sub.stack().last().unwrap(), &[1]);

        // 4. Test BEQ instruction:
        // Case 4a: rs1 == rs2 -> Branch Taken: target = 0x1000 + 40 = 0x1028
        let beq_taken = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1028,
            opcode: RiscvOpcode::Beq,
            rs1_val: 77,
            rs2_val: 77,
            rd_val: 0,
            imm: 40,
        };
        assert!(beq_taken.is_valid());
        let mut b_beq_t = ScriptBuilder::new();
        RiscvScript::emit_beq_step_verifier(&mut b_beq_t);
        let wit_beq_t = RiscvScript::create_branch_witness(&beq_taken);
        let mut vm_beq_t = Vm::with_witness(wit_beq_t);
        assert!(vm_beq_t.execute(b_beq_t.as_bytes()).expect("BEQ taken failed"));
        assert_eq!(vm_beq_t.stack().last().unwrap(), &[1]);

        // Case 4b: rs1 != rs2 -> Branch Not Taken: target = 0x1000 + 4 = 0x1004
        let beq_not_taken = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1004,
            opcode: RiscvOpcode::Beq,
            rs1_val: 77,
            rs2_val: 99,
            rd_val: 0,
            imm: 40,
        };
        assert!(beq_not_taken.is_valid());
        let mut b_beq_nt = ScriptBuilder::new();
        RiscvScript::emit_beq_step_verifier(&mut b_beq_nt);
        let wit_beq_nt = RiscvScript::create_branch_witness(&beq_not_taken);
        let mut vm_beq_nt = Vm::with_witness(wit_beq_nt);
        assert!(vm_beq_nt.execute(b_beq_nt.as_bytes()).expect("BEQ not taken failed"));
        assert_eq!(vm_beq_nt.stack().last().unwrap(), &[1]);

        // 5. Test BNE instruction:
        // Case 5a: rs1 != rs2 -> Branch Taken: target = 0x1000 + 16 = 0x1010
        let bne_taken = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1010,
            opcode: RiscvOpcode::Bne,
            rs1_val: 12,
            rs2_val: 34,
            rd_val: 0,
            imm: 16,
        };
        assert!(bne_taken.is_valid());
        let mut b_bne_t = ScriptBuilder::new();
        RiscvScript::emit_bne_step_verifier(&mut b_bne_t);
        let wit_bne_t = RiscvScript::create_branch_witness(&bne_taken);
        let mut vm_bne_t = Vm::with_witness(wit_bne_t);
        assert!(vm_bne_t.execute(b_bne_t.as_bytes()).expect("BNE taken failed"));
        assert_eq!(vm_bne_t.stack().last().unwrap(), &[1]);

        // Case 5b: rs1 == rs2 -> Branch Not Taken: target = 0x1000 + 4 = 0x1004
        let bne_not_taken = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1004,
            opcode: RiscvOpcode::Bne,
            rs1_val: 55,
            rs2_val: 55,
            rd_val: 0,
            imm: 16,
        };
        assert!(bne_not_taken.is_valid());
        let mut b_bne_nt = ScriptBuilder::new();
        RiscvScript::emit_bne_step_verifier(&mut b_bne_nt);
        let wit_bne_nt = RiscvScript::create_branch_witness(&bne_not_taken);
        let mut vm_bne_nt = Vm::with_witness(wit_bne_nt);
        assert!(vm_bne_nt.execute(b_bne_nt.as_bytes()).expect("BNE not taken failed"));
        assert_eq!(vm_bne_nt.stack().last().unwrap(), &[1]);

        // 6. Test LW / SW memory instructions:
        // Eff addr = 0x200 + 12 = 0x20C (word 0x83)
        let lw_step = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1004,
            opcode: RiscvOpcode::Lw,
            rs1_val: 0x200,
            rs2_val: 0,
            rd_val: 0xDEADBEEF_u32,
            imm: 12,
        };
        assert!(lw_step.is_valid());
        let mut b_lw = ScriptBuilder::new();
        RiscvScript::emit_lw_step_verifier(&mut b_lw);
        let wit_lw = RiscvScript::create_lw_witness(&lw_step);
        let mut vm_lw = Vm::with_witness(wit_lw);
        assert!(vm_lw.execute(b_lw.as_bytes()).expect("LW step failed"));
        assert_eq!(vm_lw.stack().last().unwrap(), &[1]);

        let sw_step = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1004,
            opcode: RiscvOpcode::Sw,
            rs1_val: 0x300,
            rs2_val: 0xCAFEBABE_u32,
            rd_val: 0,
            imm: 8,
        };
        assert!(sw_step.is_valid());
        let mut b_sw = ScriptBuilder::new();
        RiscvScript::emit_sw_step_verifier(&mut b_sw);
        let wit_sw = RiscvScript::create_sw_witness(&sw_step);
        let mut vm_sw = Vm::with_witness(wit_sw);
        assert!(vm_sw.execute(b_sw.as_bytes()).expect("SW step failed"));
        assert_eq!(vm_sw.stack().last().unwrap(), &[1]);

        // 7. Test ADDI instruction: x5 = x1 + 45 (100 + 45 = 145), PC: 0x1000 -> 0x1004
        let addi_step = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1004,
            opcode: RiscvOpcode::Addi,
            rs1_val: 100,
            rs2_val: 0,
            rd_val: 145,
            imm: 45,
        };
        assert!(addi_step.is_valid());
        let mut b_addi = ScriptBuilder::new();
        RiscvScript::emit_addi_step_verifier(&mut b_addi);
        let wit_addi = RiscvScript::create_addi_witness(&addi_step);
        let mut vm_addi = Vm::with_witness(wit_addi);
        assert!(vm_addi.execute(b_addi.as_bytes()).expect("ADDI step failed"));
        assert_eq!(vm_addi.stack().last().unwrap(), &[1]);

        // 8. Test SLT instruction:
        // Case 8a: 10 < 20 -> rd = 1
        let slt_true = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1004,
            opcode: RiscvOpcode::Slt,
            rs1_val: 10,
            rs2_val: 20,
            rd_val: 1,
            imm: 0,
        };
        assert!(slt_true.is_valid());
        let mut b_slt_t = ScriptBuilder::new();
        RiscvScript::emit_slt_step_verifier(&mut b_slt_t);
        let wit_slt_t = RiscvScript::create_slt_witness(&slt_true);
        let mut vm_slt_t = Vm::with_witness(wit_slt_t);
        assert!(vm_slt_t.execute(b_slt_t.as_bytes()).expect("SLT true failed"));
        assert_eq!(vm_slt_t.stack().last().unwrap(), &[1]);

        // Case 8b: 30 < 20 -> rd = 0
        let slt_false = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1004,
            opcode: RiscvOpcode::Slt,
            rs1_val: 30,
            rs2_val: 20,
            rd_val: 0,
            imm: 0,
        };
        assert!(slt_false.is_valid());
        let mut b_slt_f = ScriptBuilder::new();
        RiscvScript::emit_slt_step_verifier(&mut b_slt_f);
        let wit_slt_f = RiscvScript::create_slt_witness(&slt_false);
        let mut vm_slt_f = Vm::with_witness(wit_slt_f);
        assert!(vm_slt_f.execute(b_slt_f.as_bytes()).expect("SLT false failed"));
        assert_eq!(vm_slt_f.stack().last().unwrap(), &[1]);

        // 9. Test SLTI instruction: 15 < 25 -> rd = 1
        let slti_step = RiscvStep {
            pc_curr: 0x1000,
            pc_next: 0x1004,
            opcode: RiscvOpcode::Slti,
            rs1_val: 15,
            rs2_val: 0,
            rd_val: 1,
            imm: 25,
        };
        assert!(slti_step.is_valid());
        let mut b_slti = ScriptBuilder::new();
        RiscvScript::emit_slti_step_verifier(&mut b_slti);
        let wit_slti = RiscvScript::create_slti_witness(&slti_step);
        let mut vm_slti = Vm::with_witness(wit_slti);
        assert!(vm_slti.execute(b_slti.as_bytes()).expect("SLTI step failed"));
        assert_eq!(vm_slti.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_end_to_end_stwo_proof_to_taptree_compilation() {
        // Setup 3 mixed-degree trace columns
        let col0 = MixedColumn::new((0..16).map(|i| M31::new(i * 10)).collect());
        let col1 = MixedColumn::new((0..8).map(|i| M31::new(i * 20 + 1)).collect());
        let col2 = MixedColumn::new((0..4).map(|i| M31::new(i * 30 + 2)).collect());
        let columns = vec![col0, col1, col2];

        let mixed_tree = MixedBatchMerkleTree::new(columns.clone());
        let trace_root = mixed_tree.root();

        // Grind PoW for trace root
        let pow_bits = 8;
        let trace_pow_nonce = {
            let mut nonce = 0u64;
            while !katamoto_fri::Transcript::verify_pow(&trace_root, nonce, pow_bits) {
                nonce += 1;
            }
            nonce
        };

        // Construct mock Stwo proof
        let (ood_x, ood_y) = (QM31::from_u32(17, 0, 0, 0), QM31::from_u32(0, 0, 0, 0));
        let ood_evaluations = StwoOodEvaluations {
            ood_point_x: ood_x,
            ood_point_y: ood_y,
            trace_evals: vec![QM31::from_u32(10, 0, 0, 0)],
            quotient_eval: QM31::from_u32(5, 0, 0, 0),
        };

        let fri_proof = StwoFriProof {
            round_commitments: vec![[0x11u8; 32], [0x22u8; 32]],
            queries: vec![
                StwoFriQuery {
                    query_idx: 3,
                    f_p: M31::new(100),
                    f_conj: M31::new(200),
                    merkle_proof: MerkleProof {
                        leaf: [0u8; 32],
                        siblings: vec![],
                        directions: vec![],
                    },
                },
            ],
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
            pow_nonce: trace_pow_nonce,
            pow_bits,
        };

        let riscv_statement = RiscvStatement {
            initial_pc: 0x00010000,
            final_pc: 0x00010004,
            cycle_count: 1,
            initial_state_root: [0x01; 32],
            final_state_root: [0x02; 32],
            program_digest: [0x03; 32],
        };

        let riscv_step = RiscvStep {
            pc_curr: 0x00010000,
            pc_next: 0x00010004,
            opcode: RiscvOpcode::Add,
            rs1_val: 100,
            rs2_val: 200,
            rd_val: 300,
            imm: 0,
        };

        // Compile Stwo Proof into TapTree
        let package = StwoTapTreeCompiler::compile(
            &proof,
            &columns,
            7, // query row index 7
            Some(&riscv_statement),
            Some(&riscv_step),
        );

        assert!(package.telemetry.conforms_to_consensus);
        assert_eq!(package.tap_tree.leaves.len(), 5);

        // Execute and verify EVERY leaf spend in the Bitcoin Script Vm!
        for spend in &package.spends {
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            let ok = vm
                .execute(&spend.leaf_script)
                .unwrap_or_else(|e| panic!("Execution of leaf '{}' failed: {:?}", spend.leaf_name, e));
            assert!(ok, "Leaf '{}' did not evaluate to true", spend.leaf_name);
            assert_eq!(
                vm.stack().last().unwrap(),
                &[1],
                "Leaf '{}' stack top must be 1",
                spend.leaf_name
            );
        }

        println!(
            "Stwo TapTree Verified Successfully! Leaves={}, Total Script={} B, Max Witness={} B",
            package.telemetry.total_leaves,
            package.telemetry.total_script_bytes,
            package.telemetry.max_witness_bytes
        );
    }

    #[test]
    fn test_stwo_taptree_compilation_with_4to1_skip_folding() {
        let col0 = MixedColumn::new((0..16).map(|i| M31::new(i * 10)).collect());
        let col1 = MixedColumn::new((0..8).map(|i| M31::new(i * 20 + 1)).collect());
        let columns = vec![col0, col1];
        let mixed_tree = MixedBatchMerkleTree::new(columns.clone());
        let trace_root = mixed_tree.root();

        let pow_bits = 8;
        let mut trace_pow_nonce = 0u64;
        while !katamoto_fri::Transcript::verify_pow(&trace_root, trace_pow_nonce, pow_bits) {
            trace_pow_nonce += 1;
        }

        let ood_evaluations = StwoOodEvaluations {
            ood_point_x: QM31::from_u32(11, 0, 0, 0),
            ood_point_y: QM31::from_u32(22, 0, 0, 0),
            trace_evals: vec![QM31::from_u32(33, 0, 0, 0)],
            quotient_eval: QM31::from_u32(44, 0, 0, 0),
        };

        // 2 queries in FRI proof
        let fri_proof = StwoFriProof {
            round_commitments: vec![[0x11u8; 32]],
            queries: vec![
                StwoFriQuery {
                    query_idx: 1,
                    f_p: M31::new(100),
                    f_conj: M31::new(200),
                    merkle_proof: MerkleProof {
                        leaf: [0u8; 32],
                        siblings: vec![],
                        directions: vec![],
                    },
                },
                StwoFriQuery {
                    query_idx: 3,
                    f_p: M31::new(300),
                    f_conj: M31::new(400),
                    merkle_proof: MerkleProof {
                        leaf: [0u8; 32],
                        siblings: vec![],
                        directions: vec![],
                    },
                },
            ],
            final_poly_coefficients: vec![QM31::ONE],
        };

        let proof = StwoProof {
            statement_hash: [0x55; 32],
            preprocessed_root: None,
            trace_root,
            lookup_root: None,
            quotient_root: [0x66; 32],
            ood_evaluations,
            fri_proof,
            pow_nonce: trace_pow_nonce,
            pow_bits,
        };

        // Compile with 4-to-1 skip folding (batches 2 queries into 1 skip-folding leaf)
        let package_4to1 = StwoTapTreeCompiler::compile_with_arity(
            &proof,
            &columns,
            3,
            None,
            None,
            FoldingArity::FourToOne,
        );

        // Leaves: pow (1) + trace merkle (1) + ood quotient (1) + 4-to-1 fri fold (1) = 4 leaves
        assert_eq!(package_4to1.tap_tree.leaves.len(), 4);
        assert_eq!(package_4to1.spends.len(), 4);
        assert!(package_4to1.telemetry.conforms_to_consensus);

        // Verify every leaf spend in Bitcoin Script Vm
        for spend in &package_4to1.spends {
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            let ok = vm
                .execute(&spend.leaf_script)
                .unwrap_or_else(|e| panic!("Leaf '{}' execution failed: {:?}", spend.leaf_name, e));
            assert!(ok, "Leaf '{}' did not evaluate to true", spend.leaf_name);
            assert_eq!(vm.stack().last().unwrap(), &[1]);
        }
    }

    #[test]
    fn test_canonical_fixed_recursive_taptree_verification() {
        let stmt = RiscvStatement {
            initial_pc: 0x00010000,
            final_pc: 0x00010020,
            cycle_count: 8,
            initial_state_root: [0x11; 32],
            final_state_root: [0x22; 32],
            program_digest: [0x33; 32],
        };

        // Synthesize canonical recursive proof
        let recursive_proof = CanonicalRecursiveProof::synthesize(stmt);
        assert_eq!(recursive_proof.canonical_columns.len(), 16);
        assert_eq!(recursive_proof.config.log_degree, 8);

        // Compile into pinned 8-leaf TapTree
        let (tap_tree, spends) = CanonicalRecursiveTapTree::compile(&recursive_proof, 42);
        assert_eq!(tap_tree.leaves.len(), CanonicalRecursiveTapTree::PINNED_LEAF_COUNT);
        assert_eq!(spends.len(), CanonicalRecursiveTapTree::PINNED_LEAF_COUNT);

        // Verify leaf names match constant specification
        for (i, name) in CanonicalRecursiveTapTree::PINNED_LEAF_NAMES.iter().enumerate() {
            assert_eq!(&spends[i].leaf_name, name);
        }

        // Execute all 8 pinned leaves in Bitcoin Script VM!
        for spend in &spends {
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            let ok = vm
                .execute(&spend.leaf_script)
                .unwrap_or_else(|e| panic!("Execution of leaf '{}' failed: {:?}", spend.leaf_name, e));
            assert!(ok, "Leaf '{}' failed", spend.leaf_name);
            assert_eq!(vm.stack().last().unwrap(), &[1]);
        }

        println!(
            "Canonical Recursive Verifier TapTree Verified! Pinned Leaves={}, Root=0x{}",
            tap_tree.leaves.len(),
            hex::encode(tap_tree.root())
        );
    }

    #[test]
    fn test_dual_backend_compiler_opcat_vs_bitvm() {
        let col0 = MixedColumn::new((0..16).map(|i| M31::new(i * 10)).collect());
        let col1 = MixedColumn::new((0..8).map(|i| M31::new(i * 20 + 1)).collect());
        let columns = vec![col0, col1];
        let mixed_tree = MixedBatchMerkleTree::new(columns.clone());
        let trace_root = mixed_tree.root();

        let ood_evaluations = StwoOodEvaluations {
            ood_point_x: QM31::from_u32(17, 0, 0, 0),
            ood_point_y: QM31::ZERO,
            trace_evals: vec![QM31::from_u32(10, 0, 0, 0)],
            quotient_eval: QM31::from_u32(5, 0, 0, 0),
        };

        let fri_proof = StwoFriProof {
            round_commitments: vec![[0x11u8; 32]],
            queries: vec![
                StwoFriQuery {
                    query_idx: 1,
                    f_p: M31::new(100),
                    f_conj: M31::new(200),
                    merkle_proof: MerkleProof {
                        leaf: [0u8; 32],
                        siblings: vec![],
                        directions: vec![],
                    },
                },
            ],
            final_poly_coefficients: vec![QM31::ONE],
        };

        let pow_bits = 8;
        let mut pow_nonce = 0u64;
        while !katamoto_fri::Transcript::verify_pow(&trace_root, pow_nonce, pow_bits) {
            pow_nonce += 1;
        }

        let proof = StwoProof {
            statement_hash: [0xaa; 32],
            preprocessed_root: None,
            trace_root,
            lookup_root: None,
            quotient_root: [0xbb; 32],
            ood_evaluations,
            fri_proof,
            pow_nonce,
            pow_bits,
        };

        // 1. Compile for Backend A: OP_CAT Signet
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

        // 2. Compile for Backend B: Mainnet BitVM OTS
        let pkg_bitvm = DualBackendCompiler::compile(
            &proof,
            &columns,
            3,
            None,
            None,
            VerificationBackend::MainnetBitVmOts,
        );
        assert_eq!(pkg_bitvm.metrics.backend, VerificationBackend::MainnetBitVmOts);
        assert!(!pkg_bitvm.metrics.op_cat_required, "Mainnet BitVM must NOT require OP_CAT");
        assert_eq!(pkg_bitvm.metrics.tx_count, 4);
        assert!(pkg_bitvm.dispute_graph.is_some());

        // Verify that the disprove leaf executes successfully in the Bitcoin Script VM
        let disprove_spend = &pkg_bitvm.spends[1];
        let mut vm = Vm::with_witness(disprove_spend.witness_items.clone());
        let ok = vm.execute(&disprove_spend.leaf_script).expect("BitVM disprove spend failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        println!(
            "Dual-Backend Comparison: OP_CAT vBytes={} (Txs: {}), BitVM OTS vBytes={} (Txs: {})",
            pkg_opcat.metrics.total_vbytes,
            pkg_opcat.metrics.tx_count,
            pkg_bitvm.metrics.total_vbytes,
            pkg_bitvm.metrics.tx_count
        );
    }

    #[test]
    fn test_zerosync_header_chain_verification_and_dispute_game() {
        // Construct a chain of 2 consecutive Bitcoin headers
        let header0 = BitcoinHeader {
            version: 1,
            prev_block_hash: [0x00; 32],
            merkle_root: [0xaa; 32],
            time: 1231006505,
            nbits: 0x1d00ffff, // Mainnet difficulty 1 target
            nonce: 2083236893,
        };

        let h0_hash = header0.block_hash();

        let header1 = BitcoinHeader {
            version: 1,
            prev_block_hash: h0_hash,
            merkle_root: [0xbb; 32],
            time: 1231007105,
            nbits: 0x1d00ffff,
            nonce: 2573394689,
        };

        let chain = HeaderChain::new(vec![header0, header1]);
        let stmt = chain.to_statement();
        assert_eq!(stmt.initial_state_root, h0_hash);
        assert_eq!(stmt.final_state_root, chain.headers[1].block_hash());

        let steps = chain.synthesize_steps();
        assert_eq!(steps.len(), 4); // 2 steps per header

        // Verify steps semantics in zkVM
        for step in &steps {
            assert!(step.is_valid());
        }

        // Compile header chain dispute tree
        let operator_key = [0x55; 32];
        let challenger_key = [0x66; 32];
        let (_graph, tree, spends) = HeaderDisputeCompiler::compile_header_dispute(
            &chain,
            operator_key,
            challenger_key,
            100_000_000,
            144,
        );

        assert_eq!(tree.leaves.len(), 2);
        assert_eq!(spends.len(), 2);

        // Execute header continuity checks in the Bitcoin Script VM
        for spend in &spends {
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            let ok = vm.execute(&spend.leaf_script).expect("Header script failed");
            assert!(ok);
            assert_eq!(vm.stack().last().unwrap(), &[1]);
        }

        println!(
            "ZeroSync Header Chain Light Client: Verified {} headers, Genesis=0x{}, Tip=0x{}",
            chain.headers.len(),
            hex::encode(h0_hash),
            hex::encode(stmt.final_state_root)
        );
    }

    #[test]
    fn test_difficulty_retargeting_nakamoto_consensus() {
        use katamoto_script::ScriptBuilder;

        let start_time = 1261000000_u32;

        // 1. Exact 2-week timespan: Target should remain identical to 0x1d00ffff
        let target_exact = DifficultyRetargeter::compute_next_target(
            0x1d00ffff,
            start_time,
            start_time + POW_TARGET_TIMESPAN,
        );
        assert_eq!(target_exact, 0x1d00ffff);

        // 2. Halved timespan (blocks mined 2x faster, 604,800s):
        // Difficulty doubles, target halves (mantissa shifts into lower byte: 0x1c7fff80)
        let target_halved = DifficultyRetargeter::compute_next_target(
            0x1d00ffff,
            start_time,
            start_time + (POW_TARGET_TIMESPAN / 2),
        );
        assert_eq!(target_halved, 0x1c7fff80);

        // 3. Ultra-fast timespan (e.g. 50,000s): Must clamp to T / 4 (factor of 4 max adjustment)
        let target_ultra_fast = DifficultyRetargeter::compute_next_target(
            0x1d00ffff,
            start_time,
            start_time + 50_000,
        );
        let target_min_clamped = DifficultyRetargeter::compute_next_target(
            0x1d00ffff,
            start_time,
            start_time + MIN_TIMESPAN,
        );
        assert_eq!(target_ultra_fast, target_min_clamped);
        assert_eq!(target_ultra_fast, 0x1c3fffc0);

        // 4. Test Bitcoin Script timespan clamping verifier gadget in Vm
        let mut b_clamp = ScriptBuilder::new();
        let clamped = DifficultyRetargeter::clamp_timespan(604_800);
        HeaderScript::emit_timespan_clamping_verifier(&mut b_clamp, clamped);
        let wit_clamp = HeaderScript::create_timespan_witness(start_time, start_time + 604_800);

        let mut vm_clamp = Vm::with_witness(wit_clamp);
        let ok_clamp = vm_clamp.execute(b_clamp.as_bytes()).expect("Timespan clamping script failed");
        assert!(ok_clamp);
        assert_eq!(vm_clamp.stack().last().unwrap(), &[1]);

        // 5. Epoch dispute compiler integration test
        let h_first = BitcoinHeader {
            version: 1,
            prev_block_hash: [0x01; 32],
            merkle_root: [0xaa; 32],
            time: start_time,
            nbits: 0x1d00ffff,
            nonce: 100,
        };
        let h_last = BitcoinHeader {
            version: 1,
            prev_block_hash: [0x02; 32],
            merkle_root: [0xbb; 32],
            time: start_time + (POW_TARGET_TIMESPAN / 2),
            nbits: 0x1d00ffff,
            nonce: 200,
        };
        let h_next = BitcoinHeader {
            version: 1,
            prev_block_hash: h_last.block_hash(),
            merkle_root: [0xcc; 32],
            time: start_time + (POW_TARGET_TIMESPAN / 2) + 600,
            nbits: 0x1c7fff80, // Correct retargeted difficulty
            nonce: 300,
        };

        assert!(DifficultyRetargeter::verify_epoch_transition(&h_first, &h_last, &h_next));

        let operator_key = [0x11; 32];
        let challenger_key = [0x22; 32];
        let (_graph, tree, spends) = HeaderDisputeCompiler::compile_epoch_transition_dispute(
            &h_first,
            &h_last,
            &h_next,
            operator_key,
            challenger_key,
            100_000_000,
            144,
        );

        assert_eq!(tree.leaves.len(), 2);
        for spend in &spends {
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            let ok = vm.execute(&spend.leaf_script).unwrap_or_else(|e| {
                panic!("Epoch dispute spend '{}' failed: {:?}", spend.leaf_name, e)
            });
            assert!(ok);
            assert_eq!(vm.stack().last().unwrap(), &[1]);
        }
    }

    #[test]
    fn test_aggregated_recursive_proof_and_compressed_taptree() {
        // Construct 4 application statements
        let stmt0 = RiscvStatement {
            initial_pc: 0x1000,
            final_pc: 0x1020,
            cycle_count: 8,
            initial_state_root: [0x11; 32],
            final_state_root: [0x12; 32],
            program_digest: [0x13; 32],
        };
        let stmt1 = RiscvStatement {
            initial_pc: 0x2000,
            final_pc: 0x2040,
            cycle_count: 16,
            initial_state_root: [0x21; 32],
            final_state_root: [0x22; 32],
            program_digest: [0x23; 32],
        };
        let stmt2 = RiscvStatement {
            initial_pc: 0x3000,
            final_pc: 0x3060,
            cycle_count: 24,
            initial_state_root: [0x31; 32],
            final_state_root: [0x32; 32],
            program_digest: [0x33; 32],
        };
        let stmt3 = RiscvStatement {
            initial_pc: 0x4000,
            final_pc: 0x4080,
            cycle_count: 32,
            initial_state_root: [0x41; 32],
            final_state_root: [0x42; 32],
            program_digest: [0x43; 32],
        };

        let aggregated = AggregatedRecursiveProof::aggregate(vec![stmt0, stmt1, stmt2, stmt3]);
        assert_eq!(aggregated.inner_statements.len(), 4);

        // 1. Compile 8-leaf Canonical TapTree with aggregated statement inclusion
        let (tree_8, spends_8) = CanonicalRecursiveTapTree::compile_aggregated(&aggregated, 5, 2);
        assert_eq!(tree_8.leaves.len(), 8);
        assert_eq!(spends_8.len(), 8);

        for spend in &spends_8 {
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            let ok = vm.execute(&spend.leaf_script).unwrap_or_else(|e| {
                panic!("8-leaf spend '{}' failed: {:?}", spend.leaf_name, e)
            });
            assert!(ok, "Leaf '{}' failed", spend.leaf_name);
            assert_eq!(vm.stack().last().unwrap(), &[1]);
        }

        // 2. Compile 4-leaf Compressed TapTree (depth 2) with aggregated statement inclusion
        let (tree_4, spends_4) = CompressedCanonicalTapTree::compile(&aggregated, 5, 2);
        assert_eq!(tree_4.leaves.len(), 4);
        assert_eq!(spends_4.len(), 4);

        for spend in &spends_4 {
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            let ok = vm.execute(&spend.leaf_script).unwrap_or_else(|e| {
                panic!("4-leaf compressed spend '{}' failed: {:?}", spend.leaf_name, e)
            });
            assert!(ok, "Compressed leaf '{}' failed", spend.leaf_name);
            assert_eq!(vm.stack().last().unwrap(), &[1]);
        }
    }

    #[test]
    fn test_riscv_extended_shift_branch_and_upper_imm() {
        use katamoto_script::{builder::encode_num, ScriptBuilder, Vm};
        use riscv::{RiscvOpcode, RiscvScript, RiscvStep};

        // 1. SLL & SRL semantics
        let sll_step = RiscvStep {
            pc_curr: 0x100,
            pc_next: 0x104,
            opcode: RiscvOpcode::Sll,
            rs1_val: 0x0f,
            rs2_val: 4,
            rd_val: 0xf0,
            imm: 0,
        };
        assert!(sll_step.is_valid());

        let srl_step = RiscvStep {
            pc_curr: 0x104,
            pc_next: 0x108,
            opcode: RiscvOpcode::Srl,
            rs1_val: 0xf0,
            rs2_val: 4,
            rd_val: 0x0f,
            imm: 0,
        };
        assert!(srl_step.is_valid());

        // 2. BLT taken in Bitcoin Script VM
        let blt_step = RiscvStep {
            pc_curr: 0x200,
            pc_next: 0x210,
            opcode: RiscvOpcode::Blt,
            rs1_val: 10,
            rs2_val: 25,
            rd_val: 0,
            imm: 16,
        };
        assert!(blt_step.is_valid());

        let mut blt_builder = ScriptBuilder::new();
        RiscvScript::emit_blt_step_verifier(&mut blt_builder);
        let blt_wit = vec![
            encode_num(blt_step.imm as i64),
            encode_num(blt_step.pc_next as i64),
            encode_num(blt_step.pc_curr as i64),
            encode_num(blt_step.rs2_val as i64),
            encode_num(blt_step.rs1_val as i64),
        ];
        let mut vm_blt = Vm::with_witness(blt_wit);
        assert!(vm_blt.execute(blt_builder.as_bytes()).expect("BLT script failed"));

        // 3. BGE not taken in Bitcoin Script VM
        let bge_step = RiscvStep {
            pc_curr: 0x300,
            pc_next: 0x304,
            opcode: RiscvOpcode::Bge,
            rs1_val: 5,
            rs2_val: 20,
            rd_val: 0,
            imm: 32,
        };
        assert!(bge_step.is_valid());

        let mut bge_builder = ScriptBuilder::new();
        RiscvScript::emit_bge_step_verifier(&mut bge_builder);
        let bge_wit = vec![
            encode_num(bge_step.imm as i64),
            encode_num(bge_step.pc_next as i64),
            encode_num(bge_step.pc_curr as i64),
            encode_num(bge_step.rs2_val as i64),
            encode_num(bge_step.rs1_val as i64),
        ];
        let mut vm_bge = Vm::with_witness(bge_wit);
        assert!(vm_bge.execute(bge_builder.as_bytes()).expect("BGE script failed"));

        // 4. LUI & AUIPC in Bitcoin Script VM
        let lui_step = RiscvStep {
            pc_curr: 0x400,
            pc_next: 0x404,
            opcode: RiscvOpcode::Lui,
            rs1_val: 0,
            rs2_val: 0,
            rd_val: 0x1234_5000,
            imm: 0x1234_5000,
        };
        assert!(lui_step.is_valid());
        let mut lui_builder = ScriptBuilder::new();
        RiscvScript::emit_lui_step_verifier(&mut lui_builder);
        let mut vm_lui = Vm::with_witness(RiscvScript::create_lui_witness(&lui_step));
        assert!(vm_lui.execute(lui_builder.as_bytes()).expect("LUI script failed"));

        let auipc_step = RiscvStep {
            pc_curr: 0x404,
            pc_next: 0x408,
            opcode: RiscvOpcode::Auipc,
            rs1_val: 0,
            rs2_val: 0,
            rd_val: 0x0001_0404,
            imm: 0x0001_0000,
        };
        assert!(auipc_step.is_valid());
        let mut auipc_builder = ScriptBuilder::new();
        RiscvScript::emit_auipc_step_verifier(&mut auipc_builder);
        let mut vm_auipc = Vm::with_witness(RiscvScript::create_auipc_witness(&auipc_step));
        assert!(vm_auipc.execute(auipc_builder.as_bytes()).expect("AUIPC script failed"));
    }

    #[test]
    fn test_stwo_proof_structural_integrity_and_batch_fri_compile() {
        use compiler::{BatchCompilationSummary, FoldingArity, StwoTapTreeCompiler};
        use katamoto_field::{qm31::QM31, M31};
        use katamoto_fri::merkle::MerkleTree;
        use katamoto_script::Vm;
        use proof::{StwoFriProof, StwoFriQuery, StwoOodEvaluations, StwoProof};
        use sha2::{Digest, Sha256};

        let leaves: Vec<[u8; 32]> = (0..8)
            .map(|i| {
                let h = Sha256::digest(format!("fri_row_{}", i).as_bytes());
                let mut out = [0u8; 32];
                out.copy_from_slice(&h);
                out
            })
            .collect();
        let tree = MerkleTree::new(leaves);
        let root = tree.root();

        let queries: Vec<StwoFriQuery> = (0..4)
            .map(|i| StwoFriQuery {
                query_idx: i,
                f_p: M31::new(100 + i as u64),
                f_conj: M31::new(200 + i as u64),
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
                round_commitments: vec![root],
                queries,
                final_poly_coefficients: vec![QM31::from_u32(42, 0, 0, 0)],
            },
            pow_nonce: 0,
            pow_bits: 0,
        };

        // 1. Valid proof passes structural integrity audit
        assert!(proof.verify_structural_integrity().is_ok());

        // 2. Tampered Merkle root fails structural integrity audit
        let mut bad_proof = proof.clone();
        bad_proof.fri_proof.round_commitments[0][0] ^= 0xff;
        assert!(bad_proof.verify_structural_integrity().is_err());

        // 3. Batch compile all 4 FRI queries into a TapTree and execute in VM
        let (tap_tree, spends, summary): (_, _, BatchCompilationSummary) =
            StwoTapTreeCompiler::compile_batched_fri_queries(&proof, FoldingArity::FourToOne);
        assert_eq!(summary.query_count, 4);
        assert_eq!(summary.total_leaves, 4);
        assert!(summary.conforms_to_520_byte_limit);
        assert_eq!(tap_tree.leaves.len(), 4);

        for spend in &spends {
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            assert!(vm.execute(&spend.leaf_script).expect("Batched FRI spend failed"));
        }
    }
}



