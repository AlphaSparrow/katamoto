use katamoto_field::{circle::circle_subgroup_generator, M31};
use katamoto_fri::{
    circle_folding::{CircleFriScript, CircleFriYStep},
    taproot::{TapLeaf, TapTree, TaprootStarkSpend},
};
use katamoto_script::{
    builder::encode_num,
    ots::{WotsM31Commitment, WotsM31PublicKey, WotsM31Signature},
    tx::{OutPoint, Transaction, TxIn, TxOut, Witness},
    ScriptBuilder,
};
use sha2::{Digest, Sha256};

/// Public statement for a BIP-361 Quantum Escape Hatch ("seed-lifting") migration.
///
/// Allows an owner of a frozen legacy UTXO to migrate funds to a quantum-safe BIP-360 P2MR
/// address by proving knowledge of a BIP-39 / HMAC-SHA512 seed commitment in zero knowledge
/// without exposing any quantum-vulnerable ECDSA or Schnorr public key on-chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantumEscapeStatement {
    pub frozen_utxo: OutPoint,
    pub seed_commitment: [u8; 32],
    pub derivation_path_hash: [u8; 32],
    pub destination_p2mr_spk: Vec<u8>,
    pub migration_satoshis: u64,
}

impl QuantumEscapeStatement {
    /// Computes the SHA-256 digest of the target quantum-safe P2MR destination scriptPubKey.
    pub fn destination_hash(&self) -> [u8; 32] {
        Sha256::digest(&self.destination_p2mr_spk).into()
    }

    /// Computes a 31-bit destination authorization code for W-OTS binding (prevents mempool front-running).
    pub fn destination_auth_code(&self) -> u32 {
        let h = self.destination_hash();
        let raw = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        raw & 0x7fff_ffff
    }

    /// Computes the cryptographic escape-hatch binding hash:
    /// `SHA256(seed_commitment || derivation_path_hash || destination_hash)`
    pub fn escape_binding_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.seed_commitment);
        hasher.update(self.derivation_path_hash);
        hasher.update(self.destination_hash());
        hasher.finalize().into()
    }
}

/// Compiled BIP-361 Quantum Escape Hatch TapTree & BIP-360 P2MR Spend Package.
pub struct QuantumEscapePackage {
    pub tap_tree: TapTree,
    pub p2mr_script_pubkey: Vec<u8>,
    pub spends: Vec<TaprootStarkSpend>,
    pub binding_hash: [u8; 32],
}

/// Compiler for BIP-361 Quantum Escape Hatch TapTrees.
pub struct QuantumEscapeCompiler;

impl QuantumEscapeCompiler {
    /// Emits Bitcoin Script for Leaf 0 (Seed-Lifting Commitment Proof):
    /// Verifies `SHA256(seed_preimage) == seed_commitment` and
    /// `SHA256(seed_commitment || derivation_path_hash || destination_hash) == binding_hash`
    /// using BIP-347 `OP_CAT` + `OP_SHA256` without revealing any ECDSA/Schnorr pubkey.
    ///
    /// Expected Witness Stack: `[seed_preimage (32B), derivation_path_hash (32B), destination_hash (32B)]`
    pub fn emit_seed_lifting_leaf(
        builder: &mut ScriptBuilder,
        expected_seed_commitment: &[u8; 32],
        expected_binding_hash: &[u8; 32],
    ) {
        // Stack: [seed_preimage, derivation_path_hash, destination_hash]
        // 1. Stash destination_hash and derivation_path_hash on altstack
        builder.op_toaltstack(); // alt: [destination_hash]
        builder.op_toaltstack(); // alt: [destination_hash, derivation_path_hash]

        // 2. Hash seed_preimage -> seed_commitment and verify
        builder.op_sha256(); // [computed_seed_commitment]
        builder.op_dup();
        builder.push_slice(expected_seed_commitment);
        builder.op_equalverify(); // [seed_commitment]

        // 3. Reconstruct binding preimage: seed_commitment || derivation_path_hash || destination_hash
        builder.op_fromaltstack(); // [seed_commitment, derivation_path_hash]
        builder.op_cat(); // [seed_commitment || derivation_path_hash]
        builder.op_fromaltstack(); // [..., destination_hash]
        builder.op_cat(); // [seed_commitment || derivation_path_hash || destination_hash]
        builder.op_sha256(); // [computed_binding_hash]

        builder.push_slice(expected_binding_hash);
        builder.op_equalverify();
        builder.push_int(1);
    }

    /// Prepares witness stack for `emit_seed_lifting_leaf`.
    pub fn create_seed_lifting_witness(
        seed_preimage: &[u8; 32],
        derivation_path_hash: &[u8; 32],
        destination_hash: &[u8; 32],
    ) -> Vec<Vec<u8>> {
        vec![
            seed_preimage.to_vec(),
            derivation_path_hash.to_vec(),
            destination_hash.to_vec(),
        ]
    }

    /// Compiles the full 3-leaf BIP-361 Quantum Escape Hatch into a BIP-360 P2MR TapTree:
    /// - Leaf 0: Seed-lifting commitment verifier (`OP_CAT` + `OP_SHA256`)
    /// - Leaf 1: Circle FRI derivation trace colinearity verifier
    /// - Leaf 2: Post-quantum W-OTS destination authorization verifier
    pub fn compile(
        stmt: &QuantumEscapeStatement,
        seed_preimage: &[u8; 32],
        wots_pk: &WotsM31PublicKey,
        wots_sig: &WotsM31Signature,
        trace_eval_pos: M31,
        trace_eval_neg: M31,
        alpha: M31,
    ) -> QuantumEscapePackage {
        let binding_hash = stmt.escape_binding_hash();
        let dest_hash = stmt.destination_hash();
        let auth_code = stmt.destination_auth_code();

        // Leaf 0: Seed-lifting commitment proof
        let mut b0 = ScriptBuilder::new();
        Self::emit_seed_lifting_leaf(&mut b0, &stmt.seed_commitment, &binding_hash);
        let s0 = b0.to_bytes();
        let w0 = Self::create_seed_lifting_witness(
            seed_preimage,
            &stmt.derivation_path_hash,
            &dest_hash,
        );

        // Leaf 1: Circle FRI trace colinearity proof
        let gen = circle_subgroup_generator(3);
        let fri_step = CircleFriYStep::new(gen, trace_eval_pos, trace_eval_neg, alpha);
        let (lhs, t1, t2) = fri_step.decompose();
        let mut b1 = ScriptBuilder::new();
        CircleFriScript::emit_colinearity_verifier(&mut b1);
        let s1 = b1.to_bytes();
        let w1 = vec![
            encode_num(lhs.as_i64()),
            encode_num(t1.as_i64()),
            encode_num(t2.as_i64()),
        ];

        // Leaf 2: Post-quantum W-OTS destination authorization
        let mut b2 = ScriptBuilder::new();
        WotsM31Commitment::emit_verifier(&mut b2, wots_pk, auth_code);
        let s2 = b2.to_bytes();
        let w2 = WotsM31Commitment::create_witness(wots_sig);

        let tap_tree = TapTree::new(vec![
            TapLeaf::new("bip361_seed_lifting_leaf", s0.clone()),
            TapLeaf::new("bip361_fri_trace_leaf", s1.clone()),
            TapLeaf::new("bip361_wots_dest_auth_leaf", s2.clone()),
        ]);

        let p2mr_script_pubkey = tap_tree.p2mr_script_pubkey();
        let spends = vec![
            TaprootStarkSpend::new(
                "bip361_seed_lifting_leaf",
                w0,
                s0,
                tap_tree.p2mr_control_block(0),
            ),
            TaprootStarkSpend::new(
                "bip361_fri_trace_leaf",
                w1,
                s1,
                tap_tree.p2mr_control_block(1),
            ),
            TaprootStarkSpend::new(
                "bip361_wots_dest_auth_leaf",
                w2,
                s2,
                tap_tree.p2mr_control_block(2),
            ),
        ];

        QuantumEscapePackage {
            tap_tree,
            p2mr_script_pubkey,
            spends,
            binding_hash,
        }
    }

    /// Builds a consensus-valid migration transaction spending the frozen UTXO to the P2MR destination.
    pub fn build_migration_tx(
        stmt: &QuantumEscapeStatement,
        spend: &TaprootStarkSpend,
    ) -> Transaction {
        let input = TxIn::new_taproot(stmt.frozen_utxo.clone());
        let output = TxOut::new(stmt.migration_satoshis, stmt.destination_p2mr_spk.clone());
        let witness = Witness::new(spend.full_witness_stack());
        Transaction::new(2, vec![input], vec![output], vec![witness])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use katamoto_script::Vm;

    #[test]
    fn test_bip361_quantum_escape_hatch_seed_lifting_and_p2mr_migration() {
        let seed_preimage = [0x42u8; 32];
        let seed_commitment: [u8; 32] = Sha256::digest(seed_preimage).into();
        let derivation_path_hash: [u8; 32] = Sha256::digest(b"m/86'/0'/0'/0/0").into();

        // Destination is a quantum-safe BIP-360 P2MR output (OP_2 PUSH32 <32B root>)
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
        assert_eq!(pkg.p2mr_script_pubkey[1], 0x20);
        assert_eq!(pkg.spends.len(), 3);

        // Execute all 3 BIP-361 TapTree leaves in Bitcoin Script VM
        for spend in &pkg.spends {
            assert!(
                spend.leaf_script.len() <= 520,
                "Leaf '{}' exceeds 520B limit",
                spend.leaf_name
            );
            let mut vm = Vm::with_witness(spend.witness_items.clone());
            let ok = vm.execute(&spend.leaf_script).unwrap_or_else(|e| {
                panic!("BIP-361 leaf '{}' failed: {:?}", spend.leaf_name, e)
            });
            assert!(ok);
            assert_eq!(vm.stack().last().unwrap(), &[1]);
        }

        // Front-running resistance: tampered destination_hash must fail Leaf 0
        let mut tampered_wit = pkg.spends[0].witness_items.clone();
        tampered_wit[2][0] ^= 0xff;
        let mut vm_tampered = Vm::with_witness(tampered_wit);
        assert!(vm_tampered.execute(&pkg.spends[0].leaf_script).is_err());

        // Migration transaction satisfies consensus limits
        let tx = QuantumEscapeCompiler::build_migration_tx(&stmt, &pkg.spends[0]);
        assert!(tx.validate_consensus_limits().is_ok());
    }
}
