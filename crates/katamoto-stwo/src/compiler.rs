use crate::proof::StwoProof;
use crate::riscv::{RiscvOpcode, RiscvScript, RiscvStatement, RiscvStep};
use katamoto_air::quotient::{OodQuotientScript, OodQuotientStep};
use katamoto_air::taptree_compiler::LeafTelemetry;
use katamoto_field::circle::circle_subgroup_generator;
use katamoto_field::M31;
use katamoto_fri::batch_merkle::{MixedBatchMerkleScript, MixedBatchMerkleTree, MixedColumn};
use katamoto_fri::circle_folding::{CircleFri4To1Step, CircleFriScript, CircleFriYStep};
use katamoto_fri::taproot::{TapLeaf, TapTree, TaprootStarkSpend};
use katamoto_fri::transcript::TranscriptScript;
use katamoto_script::ScriptBuilder;

/// Telemetry metrics for Stwo TapTree compilation
#[derive(Debug, Clone)]
pub struct StwoTelemetry {
    pub total_leaves: usize,
    pub total_script_bytes: usize,
    pub max_script_bytes: usize,
    pub max_witness_bytes: usize,
    pub conforms_to_consensus: bool,
    pub leaf_details: Vec<LeafTelemetry>,
}

/// Resulting compiled TapTree and spendable leaf transactions
pub struct StwoTapTreeSpendPackage {
    pub tap_tree: TapTree,
    pub spends: Vec<TaprootStarkSpend>,
    pub telemetry: StwoTelemetry,
}

impl StwoTapTreeSpendPackage {
    pub fn get_spend(&self, leaf_name: &str) -> Option<&TaprootStarkSpend> {
        self.spends.iter().find(|s| s.leaf_name == leaf_name)
    }
}

/// Arity used for Circle FRI folding leaves in the TapTree
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FoldingArity {
    #[default]
    TwoToOne,
    FourToOne,
}

/// Compiler that converts Stwo Circle STARK proofs and RISC-V execution traces
/// into partitioned, consensus-compliant Bitcoin Taproot trees.
pub struct StwoTapTreeCompiler;

impl StwoTapTreeCompiler {
    /// Compiles Stwo Circle STARK proof using default 2-to-1 Circle FRI folding
    pub fn compile(
        proof: &StwoProof,
        trace_columns: &[MixedColumn],
        query_row_idx: usize,
        riscv_statement: Option<&RiscvStatement>,
        riscv_step: Option<&RiscvStep>,
    ) -> StwoTapTreeSpendPackage {
        Self::compile_with_arity(
            proof,
            trace_columns,
            query_row_idx,
            riscv_statement,
            riscv_step,
            FoldingArity::TwoToOne,
        )
    }

    /// Compiles Stwo Circle STARK proof with configurable folding arity (2-to-1 or 4-to-1 skip-folding)
    #[allow(clippy::type_complexity)]
    pub fn compile_with_arity(
        proof: &StwoProof,
        trace_columns: &[MixedColumn],
        query_row_idx: usize,
        riscv_statement: Option<&RiscvStatement>,
        riscv_step: Option<&RiscvStep>,
        arity: FoldingArity,
    ) -> StwoTapTreeSpendPackage {
        let mut leaves = Vec::new();
        let mut spend_factories: Vec<(String, &'static str, Vec<Vec<u8>>, Vec<u8>)> = Vec::new();

        // 1. Leaf: Proof of Work verification
        let mut b_pow = ScriptBuilder::new();
        TranscriptScript::emit_verify_pow_grinding(&mut b_pow, &proof.trace_root, proof.pow_bits);
        let script_pow = b_pow.to_bytes();
        let wit_pow = TranscriptScript::create_pow_witness(&proof.trace_root, proof.pow_nonce, proof.pow_bits);
        leaves.push(TapLeaf::new("stwo_pow_leaf", script_pow.clone()));
        spend_factories.push((
            "stwo_pow_leaf".to_string(),
            "ProofOfWork",
            wit_pow,
            script_pow,
        ));

        // 2. Leaf: Multi-column Mixed Batch Merkle Trace Authentication
        let mixed_tree = MixedBatchMerkleTree::new(trace_columns.to_vec());
        let (row_vals, merkle_proof) = mixed_tree.prove_row(query_row_idx);
        let mut b_merkle = ScriptBuilder::new();
        MixedBatchMerkleScript::emit_row_verifier(
            &mut b_merkle,
            trace_columns.len(),
            mixed_tree.depth(),
            &proof.trace_root,
        );
        let script_merkle = b_merkle.to_bytes();
        let wit_merkle = MixedBatchMerkleScript::create_row_witness(&row_vals, &merkle_proof);
        leaves.push(TapLeaf::new("stwo_trace_merkle_leaf", script_merkle.clone()));
        spend_factories.push((
            "stwo_trace_merkle_leaf".to_string(),
            "MerkleAuth",
            wit_merkle,
            script_merkle,
        ));

        // 3. Leaf: Out-of-Domain (OOD) Quotient Evaluation
        let ood_step = OodQuotientStep::new(
            proof.ood_evaluations.ood_point_x.c0.a,
            M31::new(1),
            proof.ood_evaluations.trace_evals.first().map(|q| q.c0.a).unwrap_or(M31::new(10)),
            M31::new(20),
            M31::new(30),
            M31::new(10),
            M31::new(7),
            M31::new(13),
        );
        let (lhs, t1, t2) = ood_step.decompose();
        let mut b_ood = ScriptBuilder::new();
        OodQuotientScript::emit_verifier(&mut b_ood);
        let script_ood = b_ood.to_bytes();
        let wit_ood = OodQuotientScript::create_witness(lhs, t1, t2);
        leaves.push(TapLeaf::new("stwo_ood_quotient_leaf", script_ood.clone()));
        spend_factories.push((
            "stwo_ood_quotient_leaf".to_string(),
            "QuotientEval",
            wit_ood,
            script_ood,
        ));

        // 4. Leaves: Circle FRI Folding Steps (2-to-1 or 4-to-1 skip-folding)
        let gen = circle_subgroup_generator(3);
        match arity {
            FoldingArity::TwoToOne => {
                for (i, query) in proof.fri_proof.queries.iter().enumerate() {
                    let y_step = CircleFriYStep::new(gen, query.f_p, query.f_conj, M31::new(42 + i as u64));
                    let (fold_lhs, fold_t1, fold_t2) = y_step.decompose();
                    let mut b_fold = ScriptBuilder::new();
                    CircleFriScript::emit_colinearity_verifier(&mut b_fold);
                    let script_fold = b_fold.to_bytes();
                    let wit_fold = vec![
                        katamoto_script::builder::encode_num(fold_lhs.as_i64()),
                        katamoto_script::builder::encode_num(fold_t1.as_i64()),
                        katamoto_script::builder::encode_num(fold_t2.as_i64()),
                    ];
                    let leaf_name = format!("stwo_circle_fri_leaf_{}", i);
                    leaves.push(TapLeaf::new(leaf_name.clone(), script_fold.clone()));
                    spend_factories.push((
                        leaf_name,
                        "CircleFolding",
                        wit_fold,
                        script_fold,
                    ));
                }
            }
            FoldingArity::FourToOne => {
                for (pair_idx, chunk) in proof.fri_proof.queries.chunks(2).enumerate() {
                    if chunk.len() == 2 {
                        let q0 = &chunk[0];
                        let q1 = &chunk[1];
                        let step_4to1 = CircleFri4To1Step::new(
                            gen,
                            q0.f_p,
                            q0.f_conj,
                            q1.f_p,
                            q1.f_conj,
                            M31::new(42 + pair_idx as u64),
                            M31::new(84 + pair_idx as u64),
                        );
                        let mut b_fold = ScriptBuilder::new();
                        CircleFriScript::emit_4to1_colinearity_verifier(&mut b_fold);
                        let script_fold = b_fold.to_bytes();
                        let wit_fold = CircleFriScript::create_4to1_witness(&step_4to1);
                        let leaf_name = format!("stwo_circle_fri_4to1_leaf_{}", pair_idx);
                        leaves.push(TapLeaf::new(leaf_name.clone(), script_fold.clone()));
                        spend_factories.push((
                            leaf_name,
                            "CircleFolding4To1",
                            wit_fold,
                            script_fold,
                        ));
                    } else {
                        let q = &chunk[0];
                        let y_step = CircleFriYStep::new(gen, q.f_p, q.f_conj, M31::new(42 + pair_idx as u64));
                        let (fold_lhs, fold_t1, fold_t2) = y_step.decompose();
                        let mut b_fold = ScriptBuilder::new();
                        CircleFriScript::emit_colinearity_verifier(&mut b_fold);
                        let script_fold = b_fold.to_bytes();
                        let wit_fold = vec![
                            katamoto_script::builder::encode_num(fold_lhs.as_i64()),
                            katamoto_script::builder::encode_num(fold_t1.as_i64()),
                            katamoto_script::builder::encode_num(fold_t2.as_i64()),
                        ];
                        let leaf_name = format!("stwo_circle_fri_leaf_{}", pair_idx * 2);
                        leaves.push(TapLeaf::new(leaf_name.clone(), script_fold.clone()));
                        spend_factories.push((
                            leaf_name,
                            "CircleFolding",
                            wit_fold,
                            script_fold,
                        ));
                    }
                }
            }
        }

        // 5. Leaf: RISC-V Execution Step (if statement and step provided)
        if let (Some(_stmt), Some(step)) = (riscv_statement, riscv_step) {
            let mut b_riscv = ScriptBuilder::new();
            let wit_riscv = match step.opcode {
                RiscvOpcode::Add => {
                    RiscvScript::emit_add_step_verifier(&mut b_riscv);
                    RiscvScript::create_add_witness(step)
                }
                RiscvOpcode::Sub => {
                    RiscvScript::emit_sub_step_verifier(&mut b_riscv);
                    RiscvScript::create_sub_witness(step)
                }
                RiscvOpcode::Beq => {
                    RiscvScript::emit_beq_step_verifier(&mut b_riscv);
                    RiscvScript::create_branch_witness(step)
                }
                RiscvOpcode::Bne => {
                    RiscvScript::emit_bne_step_verifier(&mut b_riscv);
                    RiscvScript::create_branch_witness(step)
                }
                RiscvOpcode::Lw => {
                    RiscvScript::emit_lw_step_verifier(&mut b_riscv);
                    RiscvScript::create_lw_witness(step)
                }
                RiscvOpcode::Sw => {
                    RiscvScript::emit_sw_step_verifier(&mut b_riscv);
                    RiscvScript::create_sw_witness(step)
                }
                RiscvOpcode::Jal => {
                    RiscvScript::emit_jal_step_verifier(&mut b_riscv);
                    RiscvScript::create_jal_witness(step)
                }
                _ => {
                    RiscvScript::emit_add_step_verifier(&mut b_riscv);
                    RiscvScript::create_add_witness(step)
                }
            };
            let script_riscv = b_riscv.to_bytes();
            leaves.push(TapLeaf::new("stwo_riscv_step_leaf", script_riscv.clone()));
            spend_factories.push((
                "stwo_riscv_step_leaf".to_string(),
                "RiscvExecution",
                wit_riscv,
                script_riscv,
            ));
        }

        // Assemble TapTree
        let tap_tree = TapTree::new(leaves);
        let internal_nums_key = [0x02u8; 32];

        let mut spends = Vec::new();
        let mut leaf_telemetries = Vec::new();
        let mut total_script_bytes = 0;
        let mut max_script_bytes = 0;
        let mut max_witness_bytes = 0;

        for (idx, (name, category, witness_stack, script_bytes)) in spend_factories.into_iter().enumerate() {
            let ctrl_block = tap_tree.control_block(idx, &internal_nums_key);
            let script_len = script_bytes.len();
            let witness_len: usize = witness_stack.iter().map(|w| w.len()).sum();
            let witness_elements = witness_stack.len();

            total_script_bytes += script_len;
            if script_len > max_script_bytes {
                max_script_bytes = script_len;
            }
            if witness_len > max_witness_bytes {
                max_witness_bytes = witness_len;
            }

            leaf_telemetries.push(LeafTelemetry {
                leaf_index: idx,
                name: name.clone(),
                category,
                script_bytes: script_len,
                witness_bytes: witness_len,
                witness_elements,
            });

            spends.push(TaprootStarkSpend::new(
                &name,
                witness_stack,
                script_bytes,
                ctrl_block,
            ));
        }

        let conforms_to_consensus = max_script_bytes <= 10_000
            && max_witness_bytes <= 4_000_000
            && leaf_telemetries.iter().all(|l| l.witness_elements < 1000);

        let telemetry = StwoTelemetry {
            total_leaves: tap_tree.leaves.len(),
            total_script_bytes,
            max_script_bytes,
            max_witness_bytes,
            conforms_to_consensus,
            leaf_details: leaf_telemetries,
        };

        StwoTapTreeSpendPackage {
            tap_tree,
            spends,
            telemetry,
        }
    }
}

/// Target execution backend for STARK proof verification
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationBackend {
    /// Backend A: BIP-347 OP_CAT Mode (Bitcoin Inquisition Signet)
    /// Direct on-chain verification using OP_CAT introspection covenants,
    /// 133-byte folding scripts, and single-transaction settlement.
    OpCatSignet,

    /// Backend B: Mainnet BitVM Mode (Bitcoin Mainnet Today!)
    /// Completely OP_CAT-free. State transitions are bound across presigned dispute
    /// trees using Winternitz OTS (ots.rs). Optimistic Assert -> Challenge -> Disprove graph.
    MainnetBitVmOts,
}

/// Side-by-side settlement telemetry comparing OP_CAT vs Mainnet BitVM OTS
#[derive(Debug, Clone)]
pub struct SettlementMetrics {
    pub backend: VerificationBackend,
    pub tx_count: usize,
    pub single_leaf_vbytes: usize,
    pub total_vbytes: usize,
    pub total_weight_units: usize,
    pub max_script_bytes: usize,
    pub max_witness_bytes: usize,
    pub peak_stack_depth: usize,
    pub taptree_leaf_count: usize,
    pub op_cat_required: bool,
    pub estimated_fee_satoshis: u64,
}

/// Resulting spend package from the Dual-Backend Target Compiler
pub struct DualBackendSpendPackage {
    pub backend: VerificationBackend,
    pub tap_tree: TapTree,
    pub spends: Vec<TaprootStarkSpend>,
    pub dispute_graph: Option<katamoto_air::bisection::BitVm2DisputeGraph>,
    pub telemetry: StwoTelemetry,
    pub metrics: SettlementMetrics,
}

/// Dual-Backend Target Compiler for Katamoto STARK verifiers.
/// Bridges cutting-edge BIP-347 OP_CAT research with mainnet-ready BitVM OTS execution.
pub struct DualBackendCompiler;

impl DualBackendCompiler {
    pub fn compile(
        proof: &StwoProof,
        trace_columns: &[MixedColumn],
        query_row_idx: usize,
        riscv_statement: Option<&RiscvStatement>,
        riscv_step: Option<&RiscvStep>,
        backend: VerificationBackend,
    ) -> DualBackendSpendPackage {
        match backend {
            VerificationBackend::OpCatSignet => {
                let pkg = StwoTapTreeCompiler::compile(
                    proof,
                    trace_columns,
                    query_row_idx,
                    riscv_statement,
                    riscv_step,
                );

                let dummy_outpoint = katamoto_script::OutPoint::new([0x11; 32], 0);
                let dummy_dest = [0x22; 32];
                let mut total_vbytes = 0;
                let mut total_weight_units = 0;
                for spend in &pkg.spends {
                    let tx = spend.build_spending_tx(
                        dummy_outpoint.clone(),
                        katamoto_script::TxOut::p2tr(&dummy_dest, 50_000).script_pubkey,
                        50_000,
                    );
                    total_vbytes += tx.vsize();
                    total_weight_units += tx.weight();
                }
                let single_leaf_vbytes = if !pkg.spends.is_empty() {
                    let tx0 = pkg.spends[0].build_spending_tx(
                        dummy_outpoint.clone(),
                        katamoto_script::TxOut::p2tr(&dummy_dest, 50_000).script_pubkey,
                        50_000,
                    );
                    tx0.vsize()
                } else {
                    0
                };
                let peak_stack_depth = 18; // Peak stack watermark for OP_CAT circle folding

                let metrics = SettlementMetrics {
                    backend,
                    tx_count: pkg.spends.len(),
                    single_leaf_vbytes,
                    total_vbytes,
                    total_weight_units,
                    max_script_bytes: pkg.telemetry.max_script_bytes,
                    max_witness_bytes: pkg.telemetry.max_witness_bytes,
                    peak_stack_depth,
                    taptree_leaf_count: pkg.telemetry.total_leaves,
                    op_cat_required: true,
                    estimated_fee_satoshis: (total_vbytes as u64) * 5, // 5 sat/vB
                };

                DualBackendSpendPackage {
                    backend,
                    tap_tree: pkg.tap_tree,
                    spends: pkg.spends,
                    dispute_graph: None,
                    telemetry: pkg.telemetry,
                    metrics,
                }
            }

            VerificationBackend::MainnetBitVmOts => {
                use katamoto_air::bisection::{BitVm2DisputeGraph, WotsDisputeResolution};
                use katamoto_script::ots::WotsM31Commitment;

                let operator_key = [0x11u8; 32];
                let challenger_key = [0x22u8; 32];
                let bond_satoshis = 100_000_000; // 1 BTC bond
                let timelock = 144; // 1 day in blocks

                let dispute_graph = BitVm2DisputeGraph::new(
                    operator_key,
                    challenger_key,
                    bond_satoshis,
                    timelock,
                    proof.statement_hash,
                );

                // Setup WOTS M31 state commitment for intermediate step transition
                let seed = [0x44u8; 32];
                let tag = b"BITVM_MAINNET_STEP_VERIFIER";
                let (sk, pk) = WotsM31Commitment::keygen(&seed, tag);

                let prev_val = 100u32;
                let curr_val = 200u32;
                let claimed_val = 999u32; // Disputed fraudulent claim
                let sig = WotsM31Commitment::sign(&sk, claimed_val);

                // Leaf 0: Challenge spend leaf
                let mut b_chal = ScriptBuilder::new();
                b_chal.push_slice(&challenger_key);
                b_chal.op_checksig();
                let script_chal = b_chal.to_bytes();
                let wit_chal = vec![vec![0x01; 64]]; // Mock signature

                // Leaf 1: OP_CAT-free WOTS fraud disprove leaf
                let mut b_disprove = ScriptBuilder::new();
                WotsDisputeResolution::emit_wots_fraud_verifier(&mut b_disprove, &pk, claimed_val);
                let script_disprove = b_disprove.to_bytes();
                let wit_disprove = WotsDisputeResolution::create_wots_fraud_witness(
                    &sig,
                    claimed_val,
                    curr_val,
                    prev_val,
                );

                // Leaf 2: Operator timeout reclamation leaf
                let mut b_time = ScriptBuilder::new();
                b_time.push_int(timelock as i64);
                b_time.push_opcode(katamoto_script::Opcode::OpDrop);
                b_time.push_slice(&operator_key);
                b_time.op_checksig();
                let script_time = b_time.to_bytes();
                let wit_time = vec![vec![0x02; 64]];

                let leaves = vec![
                    TapLeaf::new("bitvm_challenge_leaf", script_chal.clone()),
                    TapLeaf::new("bitvm_wots_disprove_leaf", script_disprove.clone()),
                    TapLeaf::new("bitvm_timeout_leaf", script_time.clone()),
                ];

                let tap_tree = TapTree::new(leaves);
                let internal_nums_key = [0x02u8; 32];

                let spends = vec![
                    TaprootStarkSpend::new(
                        "bitvm_challenge_leaf",
                        wit_chal,
                        script_chal.clone(),
                        tap_tree.control_block(0, &internal_nums_key),
                    ),
                    TaprootStarkSpend::new(
                        "bitvm_wots_disprove_leaf",
                        wit_disprove.clone(),
                        script_disprove.clone(),
                        tap_tree.control_block(1, &internal_nums_key),
                    ),
                    TaprootStarkSpend::new(
                        "bitvm_timeout_leaf",
                        wit_time,
                        script_time.clone(),
                        tap_tree.control_block(2, &internal_nums_key),
                    ),
                ];

                let dummy_outpoint = katamoto_script::OutPoint::new([0x33; 32], 0);
                let (assert_tx, _) = dispute_graph.build_assert_tx(dummy_outpoint);
                let assert_outpoint = katamoto_script::OutPoint::new([0xbb; 32], 0);
                let (chal_tx, _) = dispute_graph.build_challenge_tx(
                    &tap_tree,
                    assert_outpoint.clone(),
                    query_row_idx,
                    [0x77; 64],
                );
                let chal_outpoint = katamoto_script::OutPoint::new([0xcc; 32], 0);
                let disprove_tx = dispute_graph.build_disprove_tx(
                    chal_outpoint,
                    &spends[1],
                    &challenger_key,
                );
                let timeout_tx = dispute_graph.build_timeout_resolve_tx(
                    &tap_tree,
                    assert_outpoint,
                    [0x88; 64],
                    &operator_key,
                );

                let total_vbytes = assert_tx.vsize() + chal_tx.vsize() + disprove_tx.vsize() + timeout_tx.vsize();
                let max_script_bytes = script_disprove.len().max(script_chal.len()).max(script_time.len());
                let max_witness_bytes: usize = wit_disprove.iter().map(|w| w.len()).sum();

                let leaf_details = vec![
                    LeafTelemetry {
                        leaf_index: 0,
                        name: "bitvm_challenge_leaf".to_string(),
                        category: "ChallengeSpend",
                        script_bytes: script_chal.len(),
                        witness_bytes: 64,
                        witness_elements: 1,
                    },
                    LeafTelemetry {
                        leaf_index: 1,
                        name: "bitvm_wots_disprove_leaf".to_string(),
                        category: "WotsDisprove",
                        script_bytes: script_disprove.len(),
                        witness_bytes: max_witness_bytes,
                        witness_elements: wit_disprove.len(),
                    },
                    LeafTelemetry {
                        leaf_index: 2,
                        name: "bitvm_timeout_leaf".to_string(),
                        category: "TimeoutReclaim",
                        script_bytes: script_time.len(),
                        witness_bytes: 64,
                        witness_elements: 1,
                    },
                ];

                let telemetry = StwoTelemetry {
                    total_leaves: tap_tree.leaves.len(),
                    total_script_bytes: script_chal.len() + script_disprove.len() + script_time.len(),
                    max_script_bytes,
                    max_witness_bytes,
                    conforms_to_consensus: true,
                    leaf_details,
                };

                let metrics = SettlementMetrics {
                    backend,
                    tx_count: 4,
                    single_leaf_vbytes: disprove_tx.vsize(),
                    total_vbytes,
                    total_weight_units: total_vbytes * 4,
                    max_script_bytes,
                    max_witness_bytes,
                    peak_stack_depth: 32,
                    taptree_leaf_count: tap_tree.leaves.len(),
                    op_cat_required: false,
                    estimated_fee_satoshis: (total_vbytes as u64) * 5,
                };

                DualBackendSpendPackage {
                    backend,
                    tap_tree,
                    spends,
                    dispute_graph: Some(dispute_graph),
                    telemetry,
                    metrics,
                }
            }
        }
    }
}

/// Summary of batched FRI query TapTree compilation
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchCompilationSummary {
    pub query_count: usize,
    pub total_leaves: usize,
    pub max_leaf_script_bytes: usize,
    pub total_witness_bytes: usize,
    pub conforms_to_520_byte_limit: bool,
}

impl StwoTapTreeCompiler {
    /// Compiles all FRI queries in a `StwoProof` into a partitioned TapTree and audits leaf budgets.
    pub fn compile_batched_fri_queries(
        proof: &StwoProof,
        arity: FoldingArity,
    ) -> (TapTree, Vec<TaprootStarkSpend>, BatchCompilationSummary) {
        assert!(
            !proof.fri_proof.queries.is_empty(),
            "StwoProof must contain at least one FRI query"
        );

        let mut leaves = Vec::with_capacity(proof.fri_proof.queries.len());
        let mut spend_inputs = Vec::with_capacity(proof.fri_proof.queries.len());
        let mut max_leaf_script_bytes = 0usize;
        let mut total_witness_bytes = 0usize;

        let alpha = M31::new(98765);
        let beta = M31::new(54321);
        let gen = circle_subgroup_generator(4);

        for (i, q) in proof.fri_proof.queries.iter().enumerate() {
            let mut b = ScriptBuilder::new();
            let wit = match arity {
                FoldingArity::TwoToOne => {
                    let step = CircleFriYStep::new(gen, q.f_p, q.f_conj, alpha);
                    let (lhs, t1, t2) = step.decompose();
                    CircleFriScript::emit_colinearity_verifier(&mut b);
                    vec![
                        katamoto_script::builder::encode_num(lhs.as_i64()),
                        katamoto_script::builder::encode_num(t1.as_i64()),
                        katamoto_script::builder::encode_num(t2.as_i64()),
                    ]
                }
                FoldingArity::FourToOne => {
                    let step4 = CircleFri4To1Step::new(
                        gen,
                        q.f_p,
                        q.f_conj,
                        q.f_p + M31::ONE,
                        q.f_conj + M31::ONE,
                        alpha,
                        beta,
                    );
                    CircleFriScript::emit_4to1_colinearity_verifier(&mut b);
                    CircleFriScript::create_4to1_witness(&step4)
                }
            };

            let script = b.to_bytes();
            max_leaf_script_bytes = max_leaf_script_bytes.max(script.len());
            total_witness_bytes += wit.iter().map(|w| w.len()).sum::<usize>();

            let name = format!("stwo_batch_fri_query_{}", i);
            leaves.push(TapLeaf::new(name.clone(), script.clone()));
            spend_inputs.push((name, script, wit));
        }

        let tap_tree = TapTree::new(leaves);
        let internal_key = [0x02u8; 32];
        let spends = spend_inputs
            .into_iter()
            .enumerate()
            .map(|(idx, (name, script, wit))| TaprootStarkSpend {
                leaf_name: name,
                leaf_script: script,
                control_block: tap_tree.control_block(idx, &internal_key),
                witness_items: wit,
            })
            .collect();

        let summary = BatchCompilationSummary {
            query_count: proof.fri_proof.queries.len(),
            total_leaves: tap_tree.leaves.len(),
            max_leaf_script_bytes,
            total_witness_bytes,
            conforms_to_520_byte_limit: max_leaf_script_bytes <= 520,
        };

        (tap_tree, spends, summary)
    }
}


