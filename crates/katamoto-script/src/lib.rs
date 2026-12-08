pub mod bitwise;
pub mod builder;
pub mod opcodes;
pub mod ots;
pub mod tagged_hash;
pub mod tx;
pub mod vault;
pub mod vm;

pub use bitwise::{BitwiseLookupTable, BitwiseScript};
pub use tagged_hash::{TaggedHashScript, TaprootTweakScript};
pub use vault::{PactP2mrVaultSpend, PactVault, PactVaultSpends, BIP341_NUMS_POINT};

pub use builder::{
    decode_num, emit_verify_packed_hints, encode_num, pack_m31_hints, OptimizationReport,
    ScriptBuilder, ScriptOp, ScriptOptimizer,
};
pub use opcodes::Opcode;
pub use ots::{
    EquivocationProof, LamportOTS, LamportPrivateKey, LamportPublicKey, LamportSignature,
    WinternitzOTS, WotsM31Commitment, WotsM31PrivateKey, WotsM31PublicKey, WotsM31Signature,
    WotsPrivateKey, WotsPublicKey, WotsQm31Commitment, WotsQm31PrivateKey, WotsQm31PublicKey,
    WotsQm31Signature, WotsSignature, WotsStateTransitionCommitment, WotsStateTransitionSignature,
    WOTS_M31_TOTAL, WOTS_QM31_TOTAL,
};
pub use tx::{
    compute_sha_amounts, compute_sha_outputs, compute_sha_prevouts, compute_sha_scriptpubkeys,
    compute_sha_sequences, tagged_hash, write_varint, ConsensusError, CovenantScript,
    CtvCongestionTree, CtvScript, CtvTemplate, CtvTreeNode, OutPoint, TaprootSighashBuilder,
    TaprootSighashPreimage, TaprootSighashType, TestMempoolAccept, Transaction, TxIn, TxOut,
    Witness, MAX_STANDARD_TX_WEIGHT, SEQUENCE_FINAL,
};
pub use vm::{
    ExecutionStats, OpcodeExecutionTrace, ScriptProfile, StackItem, StackWatermarkConfig, Vm,
    VmError, WatermarkReport, MAX_ELEMENT_SIZE, MAX_STACK_SIZE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn test_bip347_op_cat_basic() {
        let mut builder = ScriptBuilder::new();
        builder.push_slice(b"Hello, ");
        builder.push_slice(b"Bitcoin OP_CAT!");
        builder.op_cat();

        let mut vm = Vm::new();
        let res = vm.execute(builder.as_bytes()).expect("Execution should succeed");
        assert!(res);
        assert_eq!(vm.stack().len(), 1);
        assert_eq!(vm.stack()[0], b"Hello, Bitcoin OP_CAT!");
    }

    #[test]
    fn test_bip347_op_cat_max_element_limit() {
        let mut builder = ScriptBuilder::new();
        let chunk300 = vec![0x42; 300];
        builder.push_slice(&chunk300);
        builder.push_slice(&chunk300);
        builder.op_cat(); // 300 + 300 = 600 > 520!

        let mut vm = Vm::new();
        let err = vm.execute(builder.as_bytes()).unwrap_err();
        assert_eq!(err, VmError::ElementTooLarge(600));
    }

    #[test]
    fn test_merkle_parent_hash_gadget() {
        use sha2::{Digest, Sha256};

        let left = Sha256::digest(b"leaf_0").to_vec();
        let right = Sha256::digest(b"leaf_1").to_vec();

        // Expected parent hash: SHA256(left || right)
        let mut combined = left.clone();
        combined.extend_from_slice(&right);
        let expected_parent = Sha256::digest(&combined).to_vec();

        // Bitcoin script with OP_CAT:
        // [left, right] -> OP_CAT -> OP_SHA256 -> expected_parent -> OP_EQUAL
        let mut builder = ScriptBuilder::new();
        builder.push_slice(&left);
        builder.push_slice(&right);
        builder.op_cat();
        builder.op_sha256();
        builder.push_slice(&expected_parent);
        builder.op_equal();

        let mut vm = Vm::new();
        let ok = vm.execute(builder.as_bytes()).expect("Merkle step execution failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_script_num_encoding() {
        assert_eq!(encode_num(0), Vec::<u8>::new());
        assert_eq!(encode_num(1), vec![0x01]);
        assert_eq!(encode_num(-1), vec![0x81]);
        assert_eq!(encode_num(127), vec![0x7f]);
        assert_eq!(encode_num(128), vec![0x80, 0x00]);
        assert_eq!(encode_num(-128), vec![0x80, 0x80]);

        for num in [-2147483647, -1000, -1, 0, 1, 1000, 2147483647] {
            let enc = encode_num(num);
            let dec = decode_num(&enc, 4).unwrap();
            assert_eq!(num, dec);
        }
    }

    #[test]
    fn test_comparison_and_logic_opcodes() {
        // Test GreaterThanOrEqual & LessThanOrEqual
        let mut b = ScriptBuilder::new();
        b.push_int(10).push_int(10).op_greater_than_or_equal(); // 1
        b.push_int(9).push_int(10).op_less_than_or_equal(); // 1
        b.op_bool_and(); // 1
        b.push_int(5).push_int(2).push_int(10).op_within(); // 1 (2 <= 5 < 10)
        b.op_bool_and(); // 1
        b.push_int(7).push_int(8).op_num_not_equal(); // 1
        b.op_bool_and(); // 1

        let mut vm = Vm::new();
        let ok = vm.execute(b.as_bytes()).unwrap();
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        // Test 2SWAP and 2ROT
        let mut b2 = ScriptBuilder::new();
        // push 1, 2, 3, 4 -> 2SWAP -> 3, 4, 1, 2
        b2.push_int(1).push_int(2).push_int(3).push_int(4);
        b2.push_opcode(Opcode::Op2Swap);
        let mut vm2 = Vm::new();
        vm2.execute(b2.as_bytes()).unwrap();
        assert_eq!(vm2.stack()[0], encode_num(3));
        assert_eq!(vm2.stack()[1], encode_num(4));
        assert_eq!(vm2.stack()[2], encode_num(1));
        assert_eq!(vm2.stack()[3], encode_num(2));
    }

    #[test]
    fn test_taproot_tx_serialization_and_weights() {
        let dummy_txid = [0xabu8; 32];
        let outpoint = OutPoint::new(dummy_txid, 0);
        let input = TxIn::new_taproot(outpoint);

        let output_key = [0x55u8; 32];
        let output = TxOut::p2tr(&output_key, 100_000_000); // 1 BTC

        let witness = Witness::new(vec![
            vec![0x01, 0x02, 0x03], // witness item
            vec![0x60],             // dummy script
            vec![0xc0; 33],         // dummy control block
        ]);

        let tx = Transaction::new(2, vec![input], vec![output], vec![witness]);
        assert!(tx.has_witness());

        let raw_bytes = tx.serialize();
        assert!(!raw_bytes.is_empty());
        assert_eq!(&raw_bytes[0..4], &2i32.to_le_bytes()); // version
        assert_eq!(raw_bytes[4], 0x00); // segwit marker
        assert_eq!(raw_bytes[5], 0x01); // segwit flag

        let legacy_bytes = tx.serialize_legacy();
        assert!(legacy_bytes.len() < raw_bytes.len());

        let txid = tx.txid();
        let wtxid = tx.wtxid();
        assert_eq!(txid.len(), 64);
        assert_eq!(wtxid.len(), 64);
        assert_ne!(txid, wtxid);

        assert!(tx.weight() > 0);
        assert!(tx.vsize() > 0);
        assert!(tx.validate_consensus_limits().is_ok());
    }

    #[test]
    fn test_taproot_tx_consensus_limits_enforced() {
        let outpoint = OutPoint::new([0x11u8; 32], 0);
        let input = TxIn::new_taproot(outpoint);
        let output = TxOut::op_return(b"KATAMOTO_PROOF", 0);

        // Case 1: Witness item exceeding 520 bytes
        let oversized_item = vec![0x77u8; 521];
        let invalid_witness = Witness::new(vec![oversized_item]);
        let invalid_tx = Transaction::new(2, vec![input.clone()], vec![output.clone()], vec![invalid_witness]);
        assert_eq!(
            invalid_tx.validate_consensus_limits().unwrap_err(),
            ConsensusError::WitnessElementTooLarge(521)
        );

        // Case 2: Witness items count exceeding 1000
        let many_items = vec![vec![1u8]; 1001];
        let stack_overflow_wit = Witness::new(many_items);
        let stack_overflow_tx = Transaction::new(2, vec![input], vec![output], vec![stack_overflow_wit]);
        assert_eq!(
            stack_overflow_tx.validate_consensus_limits().unwrap_err(),
            ConsensusError::WitnessStackOverflow(1001)
        );
    }

    #[test]
    fn test_testmempoolaccept_rpc_formatter() {
        let raw_hex = "020000000001010000000000";
        let req = TestMempoolAccept::format_rpc_request(raw_hex);
        assert!(req.contains("testmempoolaccept"));
        assert!(req.contains(raw_hex));

        let curl = TestMempoolAccept::format_curl_command(raw_hex, "user", "pass", 18443);
        assert!(curl.contains("18443"));
        assert!(curl.contains("user:pass"));
    }

    #[test]
    fn test_script_optimizer_peephole_passes() {
        let mut builder = ScriptBuilder::new();
        // Push items
        builder.push_int(42);
        builder.push_int(100);

        // Redundant swap pair
        builder.op_swap();
        builder.op_swap();

        // Redundant altstack pair
        builder.op_toaltstack();
        builder.op_fromaltstack();

        // Redundant dup + drop
        builder.op_dup();
        builder.op_drop();

        // Nop
        builder.push_opcode(Opcode::OpNop);

        // Arithmetic 1add + 1sub cancellation
        builder.push_opcode(Opcode::Op1Add);
        builder.push_opcode(Opcode::Op1Sub);

        let (opt, report) = builder.optimize();
        assert_eq!(report.redundant_swaps_removed, 1);
        assert_eq!(report.altstack_pairs_removed, 1);
        assert_eq!(report.dup_drops_removed, 1);
        assert_eq!(report.nops_removed, 1);
        assert_eq!(report.arithmetic_cancels_removed, 1);
        assert!(opt.len() < builder.len());

        // Verify VM executes optimized script identically
        let mut vm = Vm::new();
        let res = vm.execute(opt.as_bytes()).unwrap();
        assert!(res);
        assert_eq!(vm.stack().len(), 2);
    }

    #[test]
    fn test_script_optimizer_advanced_constant_folding() {
        let mut builder = ScriptBuilder::new();
        builder.push_int(10);
        builder.push_int(20);

        // OP_OVER OP_OVER => OP_2DUP
        builder.op_over();
        builder.op_over();

        // Push 0 + OP_ADD => identity eliminated
        builder.push_int(0);
        builder.op_add();

        // Push 1 + OP_ADD => OP_1ADD
        builder.push_int(1);
        builder.op_add();

        // Push 0 + OP_EQUAL => OP_NOT
        builder.push_int(0);
        builder.op_equal();

        // OP_NOT OP_NOT => OP_0NOTEQUAL
        builder.op_not();
        builder.op_not();

        // Push 1 so stack evaluates to true
        builder.op_drop();
        builder.push_int(1);

        let (opt, report) = builder.optimize();
        assert!(report.stack_identities_applied >= 1);
        assert!(report.constant_folds_applied >= 3);
        assert!(opt.len() < builder.len());

        let mut vm = Vm::new();
        let res = vm.execute(opt.as_bytes()).unwrap();
        assert!(res);
    }

    #[test]
    fn test_vm_watermark_profiler_and_limits() {
        let mut builder = ScriptBuilder::new();
        for _ in 0..50 {
            builder.push_int(1);
            builder.op_toaltstack();
        }
        for _ in 0..50 {
            builder.push_int(2);
        }

        let mut vm = Vm::new();
        vm.execute(builder.as_bytes()).unwrap();

        let profile = vm.profile();
        assert_eq!(profile.stats.max_altstack_depth, 50);
        assert_eq!(profile.stats.max_combined_stack_depth, 100);
        assert!(!profile.near_stack_limit);
        assert!(profile.element_size_compliant);

        // Test combined limit overflow: 1000 items
        let mut overflow_builder = ScriptBuilder::new();
        for _ in 0..1001 {
            overflow_builder.push_int(1);
        }
        let mut overflow_vm = Vm::new();
        let err = overflow_vm.execute(overflow_builder.as_bytes()).unwrap_err();
        assert_eq!(err, VmError::StackOverflow);
    }

    #[test]
    fn test_hint_packing_and_cat_verification() {
        let hints = vec![12345u32, 67890u32, 11111u32];
        let packed = pack_m31_hints(&hints);
        assert_eq!(packed.len(), 12);

        let mut builder = ScriptBuilder::new();
        emit_verify_packed_hints(&mut builder, hints.len());

        // Witness layout: [packed, part_0, part_1, part_2]
        let witness = vec![
            packed.clone(),
            hints[0].to_le_bytes().to_vec(),
            hints[1].to_le_bytes().to_vec(),
            hints[2].to_le_bytes().to_vec(),
        ];

        let mut vm = Vm::with_witness(witness);
        let res = vm.execute(builder.as_bytes()).unwrap();
        assert!(res);
    }

    #[test]
    fn test_sighash_introspection_covenant() {
        let covenant_pubkey = [0x33u8; 32];
        let outpoint = OutPoint::new([0xaa; 32], 0);
        let input = TxIn::new_taproot(outpoint);
        let expected_output = TxOut::p2tr(&[0x44; 32], 50_000_000);
        let tx = Transaction::new(2, vec![input], vec![expected_output.clone()], vec![Witness::default()]);

        let prevout = TxOut::p2tr(&covenant_pubkey, 50_000_000);
        let preimage = tx.build_sighash_preimage(0, &[prevout]);
        let sighash = preimage.compute_sighash();

        // Expected output hash from the transaction
        let expected_sha_outputs = compute_sha_outputs(&tx.outputs);

        // Build covenant script
        let mut builder = ScriptBuilder::new();
        CovenantScript::emit_sighash_covenant_verifier(&mut builder, &expected_sha_outputs, &covenant_pubkey);

        // Build valid signature
        let mut mock_sig = [0u8; 64];
        let tag = sha2::Sha256::digest([&covenant_pubkey[..], &sighash[..]].concat());
        mock_sig[..32].copy_from_slice(&tag);

        let witness = CovenantScript::create_covenant_witness(&mock_sig, &covenant_pubkey, &preimage);
        let mut vm = Vm::with_witness(witness);
        vm.set_tx_sighash(sighash);

        let res = vm.execute(builder.as_bytes()).expect("Covenant execution should succeed");
        assert!(res);

        // Tampering test: different output hash must cause verification failure
        let tampered_outputs = [0xffu8; 32];
        let mut tampered_builder = ScriptBuilder::new();
        CovenantScript::emit_sighash_covenant_verifier(&mut tampered_builder, &tampered_outputs, &covenant_pubkey);
        let tampered_witness = CovenantScript::create_covenant_witness(&mock_sig, &covenant_pubkey, &preimage);
        let mut tampered_vm = Vm::with_witness(tampered_witness);
        tampered_vm.set_tx_sighash(sighash);
        assert_eq!(tampered_vm.execute(tampered_builder.as_bytes()).unwrap_err(), VmError::VerifyFailed);
    }

    #[test]
    fn test_taproot_sighash_all_and_single_covenants() {
        let covenant_pk = [0x55u8; 32];
        let in0 = TxIn::new_taproot(OutPoint::new([0x11; 32], 0));
        let in1 = TxIn::new_taproot(OutPoint::new([0x22; 32], 1));

        let out0 = TxOut::p2tr(&[0xaa; 32], 25_000_000);
        let out1 = TxOut::p2tr(&[0xbb; 32], 75_000_000);

        let tx = Transaction::new(
            2,
            vec![in0, in1],
            vec![out0.clone(), out1.clone()],
            vec![Witness::default(), Witness::default()],
        );

        let prev0 = TxOut::p2tr(&covenant_pk, 50_000_000);
        let prev1 = TxOut::p2tr(&covenant_pk, 50_000_000);
        let prevouts = vec![prev0, prev1];

        // 1. SIGHASH_ALL verification
        let preimage_all = TaprootSighashBuilder::build(&tx, 0, &prevouts, TaprootSighashType::All)
            .expect("SIGHASH_ALL build should succeed");
        let sighash_all = preimage_all.compute_sighash();

        let sha_all_outputs = compute_sha_outputs(&tx.outputs);
        let mut b_all = ScriptBuilder::new();
        CovenantScript::emit_taproot_sighash_all_covenant(&mut b_all, &sha_all_outputs, &covenant_pk);

        let mut sig_all = [0u8; 64];
        let tag_all = sha2::Sha256::digest([&covenant_pk[..], &sighash_all[..]].concat());
        sig_all[..32].copy_from_slice(&tag_all);

        let wit_all = CovenantScript::create_covenant_witness(&sig_all, &covenant_pk, &preimage_all);
        let mut vm_all = Vm::with_witness(wit_all);
        vm_all.set_tx_sighash(sighash_all);
        assert!(vm_all.execute(b_all.as_bytes()).unwrap());

        // 2. SIGHASH_SINGLE verification for input 1 binding to output 1
        let preimage_single = TaprootSighashBuilder::build(&tx, 1, &prevouts, TaprootSighashType::Single)
            .expect("SIGHASH_SINGLE build should succeed");
        let sighash_single = preimage_single.compute_sighash();

        let expected_single_hash = TaprootSighashBuilder::compute_single_output_hash(&out1);
        let mut b_single = ScriptBuilder::new();
        CovenantScript::emit_taproot_sighash_single_covenant(&mut b_single, &expected_single_hash, &covenant_pk);

        let mut sig_single = [0u8; 64];
        let tag_single = sha2::Sha256::digest([&covenant_pk[..], &sighash_single[..]].concat());
        sig_single[..32].copy_from_slice(&tag_single);

        let wit_single = CovenantScript::create_covenant_witness(&sig_single, &covenant_pk, &preimage_single);
        let mut vm_single = Vm::with_witness(wit_single);
        vm_single.set_tx_sighash(sighash_single);
        assert!(vm_single.execute(b_single.as_bytes()).unwrap());

        // 3. SIGHASH_SINGLE rejects mismatch when output 0 is passed instead of output 1
        let wrong_hash = TaprootSighashBuilder::compute_single_output_hash(&out0);
        let mut b_wrong = ScriptBuilder::new();
        CovenantScript::emit_taproot_sighash_single_covenant(&mut b_wrong, &wrong_hash, &covenant_pk);
        let wit_wrong = CovenantScript::create_covenant_witness(&sig_single, &covenant_pk, &preimage_single);
        let mut vm_wrong = Vm::with_witness(wit_wrong);
        vm_wrong.set_tx_sighash(sighash_single);
        assert_eq!(vm_wrong.execute(b_wrong.as_bytes()).unwrap_err(), VmError::VerifyFailed);

        // 4. SIGHASH_SINGLE out of bounds returns consensus error
        assert!(TaprootSighashBuilder::build(&tx, 2, &prevouts, TaprootSighashType::Single).is_err());
    }

    #[test]
    fn test_winternitz_ots_and_tapscript_verification() {
        let seed = [0x55u8; 32];
        let (sk, pk) = WinternitzOTS::keygen(&seed);

        let message = [0x7au8; 32];
        let sig = WinternitzOTS::sign(&sk, &message);
        assert!(WinternitzOTS::verify(&pk, &message, &sig));

        // Test 4-digit slice verification in Bitcoin Script
        let slice_count = 4;
        let mut builder = ScriptBuilder::new();
        WinternitzOTS::emit_verifier(&mut builder, &pk, &message, slice_count);

        let witness = WinternitzOTS::create_witness(&sig, slice_count);
        let mut vm = Vm::with_witness(witness);
        let res = vm.execute(builder.as_bytes()).expect("WOTS script verification should succeed");
        assert!(res);
    }

    #[test]
    fn test_lamport_ots_and_tapscript_verification() {
        let seed = [0x88u8; 32];
        let bit_count = 8;
        let (sk, pk) = LamportOTS::keygen(&seed, bit_count);

        let bits = vec![true, false, true, true, false, false, true, false];
        let sig = LamportOTS::sign(&sk, &bits);

        let mut builder = ScriptBuilder::new();
        LamportOTS::emit_verifier(&mut builder, &pk, &bits);

        let witness: Vec<Vec<u8>> = sig.preimages.into_iter().map(|p| p.to_vec()).collect();
        let mut vm = Vm::with_witness(witness);
        let res = vm.execute(builder.as_bytes()).expect("Lamport script verification should succeed");
        assert!(res);
    }

    #[test]
    fn test_wots_m31_state_commitment_op_cat_free() {
        let seed = [0x99u8; 32];
        let tag = b"M31_INTERMEDIATE_ROW_42";
        let (sk, pk) = WotsM31Commitment::keygen(&seed, tag);

        let val: u32 = 1234567890; // 31-bit value
        let sig = WotsM31Commitment::sign(&sk, val);
        assert!(WotsM31Commitment::verify(&pk, val, &sig));

        // Verify in pure Bitcoin Script (OP_CAT free!)
        let mut builder = ScriptBuilder::new();
        WotsM31Commitment::emit_verifier(&mut builder, &pk, val);

        let witness = WotsM31Commitment::create_witness(&sig);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("M31 WOTS verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        println!(
            "Mainnet OP_CAT-Free M31 Commitment: Script Size={} B, Ops={}, Witness Items={}",
            builder.len(),
            builder.opcode_count(),
            sig.preimages.len()
        );
    }

    #[test]
    fn test_wots_qm31_state_commitment_op_cat_free() {
        let seed = [0xaau8; 32];
        let tag = b"QM31_OOD_QUOTIENT_STEP";
        let (sk, pk) = WotsQm31Commitment::keygen(&seed, tag);

        let components = [10001, 20002, 30003, 40004];
        let sig = WotsQm31Commitment::sign(&sk, components);
        assert!(WotsQm31Commitment::verify(&pk, components, &sig));

        let mut builder = ScriptBuilder::new();
        WotsQm31Commitment::emit_verifier(&mut builder, &pk, components);

        let witness = WotsQm31Commitment::create_witness(&sig);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("QM31 WOTS verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        println!(
            "Mainnet OP_CAT-Free QM31 Commitment: Script Size={} B, Ops={}",
            builder.len(),
            builder.opcode_count()
        );
    }

    #[test]
    fn test_wots_m31_equivocation_slashing() {
        let seed = [0xbbu8; 32];
        let tag = b"CONTESTED_STATE_STEP_5";
        let (sk, pk) = WotsM31Commitment::keygen(&seed, tag);

        let val_a: u32 = 42;
        let val_b: u32 = 999;
        let sig_a = WotsM31Commitment::sign(&sk, val_a);
        let sig_b = WotsM31Commitment::sign(&sk, val_b);

        let equiv = EquivocationProof::detect(val_a, &sig_a, val_b, &sig_b).expect("Equivocation must be detected");
        assert!(equiv.nibble_index < WOTS_M31_TOTAL);

        let nibbles_a = WotsM31Commitment::value_to_nibbles(val_a);
        let nibbles_b = WotsM31Commitment::value_to_nibbles(val_b);
        let na = nibbles_a[equiv.nibble_index];
        let nb = nibbles_b[equiv.nibble_index];

        let mut builder = ScriptBuilder::new();
        EquivocationProof::emit_slasher(&mut builder, &pk.public_keys[equiv.nibble_index], na, nb);

        // Witness: [sig_b_nibble, sig_a_nibble]
        let witness = vec![equiv.sig_b_nibble.to_vec(), equiv.sig_a_nibble.to_vec()];
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Equivocation slashing script failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_post_quantum_vault_emergency_recovery_spend() {
        let provisional_key = [0x11u8; 32];
        let recovery_secret = [0x42u8; 32];
        let seed = [0x55u8; 32];
        let (sk, pk) = WotsM31Commitment::keygen(&seed, b"PACT_RECOVERY_KEY");

        let unvault_delay = 144; // 144 blocks
        let vault_amount = 500_000_000; // 5 BTC

        let vault = PactVault::new(
            provisional_key,
            &recovery_secret,
            pk,
            unvault_delay,
            vault_amount,
        );

        let auth_code = 1234567u32;
        let auth_sig = WotsM31Commitment::sign(&sk, auth_code);
        let spends = vault.compile_vault(auth_code);

        // Execute Quantum Recovery Path in the Bitcoin Script VM
        let witness = PactVault::create_recovery_witness(&recovery_secret, &auth_sig);
        let mut vm = Vm::with_witness(witness.clone());
        let ok = vm.execute(&spends.script_recovery).expect("Recovery script execution failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        // Build and validate emergency rescue transaction
        let vault_outpoint = OutPoint::new([0xee; 32], 0);
        let post_quantum_cold_storage = TxOut::op_return(b"QUANTUM_COLD_STORAGE", 0).script_pubkey;
        let rescue_tx = vault.build_emergency_rescue_tx(
            vault_outpoint,
            post_quantum_cold_storage,
            witness,
        );

        assert!(rescue_tx.validate_consensus_limits().is_ok());
        println!(
            "PACT Post-Quantum Vault: Rescued {} satoshis, TxID={}, VSize={} vB (Zero ECDSA / Zero Schnorr!)",
            rescue_tx.outputs[0].value,
            rescue_tx.txid(),
            rescue_tx.vsize()
        );
    }

    #[test]
    fn test_wots_state_transition_commitment_roundtrip() {
        let seed = [0x77u8; 32];
        let step = 42;
        let (sks, comm) = WotsStateTransitionCommitment::keygen(&seed, step);

        let pre_state = 100u32;
        let post_state = 200u32;
        let sig = WotsStateTransitionCommitment::sign(&sks, pre_state, post_state);

        // Native Rust verification
        assert!(comm.verify(pre_state, post_state, &sig));
        assert!(!comm.verify(pre_state + 1, post_state, &sig));
        assert!(!comm.verify(pre_state, post_state + 1, &sig));

        // Bitcoin Script execution
        let mut builder = ScriptBuilder::new();
        WotsStateTransitionCommitment::emit_verifier(&mut builder, &comm, pre_state, post_state);

        let witness = WotsStateTransitionCommitment::create_witness(&sig);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("State transition script failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_bip119_ctv_emulation_verifier() {
        let input_utxo = OutPoint::new([0xaa; 32], 0);
        let tx = Transaction {
            version: 2,
            lock_time: 0,
            inputs: vec![TxIn::new_taproot(input_utxo)],
            outputs: vec![
                TxOut::new(50_000, vec![0x51, 0x20, 0x11, 0x22]),
                TxOut::new(49_000, vec![0x51, 0x20, 0x33, 0x44]),
            ],
            witnesses: vec![Witness::default()],
        };

        let template = CtvTemplate::from_tx(&tx, 0);
        let template_hash = template.compute_template_hash();

        let mut builder = ScriptBuilder::new();
        CtvScript::emit_ctv_verifier(&mut builder, &template_hash);

        let witness = CtvScript::create_witness(&template);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("CTV script execution failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_bip119_ctv_tampered_witness_fails() {
        let input_utxo = OutPoint::new([0xbb; 32], 1);
        let tx = Transaction {
            version: 2,
            lock_time: 0,
            inputs: vec![TxIn::new_taproot(input_utxo)],
            outputs: vec![TxOut::new(100_000, vec![0x51, 0x20, 0x55, 0x66])],
            witnesses: vec![Witness::default()],
        };

        let template = CtvTemplate::from_tx(&tx, 0);
        let template_hash = template.compute_template_hash();

        let mut builder = ScriptBuilder::new();
        CtvScript::emit_ctv_verifier(&mut builder, &template_hash);

        // Tamper with the sha_outputs element (index 5) in the witness stack
        let mut witness = CtvScript::create_witness(&template);
        witness[5][0] ^= 0xff; // Flip bits in sha_outputs

        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("VM execution should terminate");
        // Script should evaluate to false because hash mismatch results in OP_EQUAL pushing false
        assert!(!ok);
    }

    #[test]
    fn test_bip119_ctv_with_output_assertion() {
        let input_utxo = OutPoint::new([0xcc; 32], 2);
        let tx = Transaction {
            version: 2,
            lock_time: 1234,
            inputs: vec![TxIn::new_taproot(input_utxo)],
            outputs: vec![
                TxOut::new(75_000, vec![0x51, 0x20, 0x77, 0x88]),
                TxOut::new(24_000, vec![0x51, 0x20, 0x99, 0x00]),
            ],
            witnesses: vec![Witness::default()],
        };

        let template = CtvTemplate::from_tx(&tx, 0);
        let template_hash = template.compute_template_hash();

        let mut builder = ScriptBuilder::new();
        CtvScript::emit_ctv_with_output_assertion(
            &mut builder,
            &template.sha_outputs,
            &template_hash,
        );

        let witness = CtvScript::create_witness(&template);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("CTV output assertion script failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_ctv_congestion_tree_binary_split() {
        let root_utxo = OutPoint::new([0xdd; 32], 0);
        let child_a = vec![0x51, 0x20, 0xaa, 0xbb];
        let child_b = vec![0x51, 0x20, 0xcc, 0xdd];

        let node = CtvCongestionTree::build_binary_split(
            root_utxo,
            1_000_000,
            1_000,
            child_a.clone(),
            child_b.clone(),
        );

        assert_eq!(node.tx.outputs.len(), 2);
        assert_eq!(node.tx.outputs[0].value, 499_500);
        assert_eq!(node.tx.outputs[1].value, 499_500);
        assert!(node.tx.validate_consensus_limits().is_ok());

        // Verify that node's script executes correctly with the generated template witness
        let witness = CtvScript::create_witness(&node.template);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(&node.script).expect("Congestion tree script execution failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_script_optimizer_verify_fusion_and_dup_nip_passes() {
        let mut b = ScriptBuilder::new();
        b.push_int(42);
        b.op_dup();
        b.op_nip(); // eliminated
        b.push_int(42);
        b.op_num_equal();
        b.op_verify(); // fused to OP_NUMEQUALVERIFY
        b.push_slice(b"abc");
        b.push_slice(b"abc");
        b.op_equal();
        b.op_verify(); // fused to OP_EQUALVERIFY
        b.push_int(1);

        let (opt, report) = b.optimize();
        assert_eq!(report.dup_drops_removed, 1);
        assert_eq!(report.verify_fusions_applied, 2);
        assert!(report.byte_savings_percent() > 0.0);
        assert!(opt.check_consensus_leaf_limit().is_ok());

        // Semantic equivalence in VM
        let mut vm_orig = Vm::new();
        let mut vm_opt = Vm::new();
        assert!(vm_orig.execute(b.as_bytes()).unwrap());
        assert!(vm_opt.execute(opt.as_bytes()).unwrap());
        assert_eq!(vm_orig.stack(), vm_opt.stack());
    }
}


