use crate::builder::ScriptBuilder;
use crate::tx::tagged_hash;
use sha2::{Digest, Sha256};

/// Bitcoin Script gadgets for BIP-340 / BIP-341 Tagged Hashes using BIP-347 OP_CAT.
///
/// A tagged hash is defined as:
///   TaggedHash(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)
///
/// Precomputing the 64-byte `SHA256(tag) || SHA256(tag)` prefix at compile time
/// reduces on-chain verification to a single `OP_CAT` + `OP_SHA256` (2 opcodes + 65-byte push),
/// provided `64 + msg.len() <= 520` (MAX_ELEMENT_SIZE).
pub struct TaggedHashScript;

impl TaggedHashScript {
    /// Computes the 64-byte domain-separation prefix: `SHA256(tag) || SHA256(tag)`.
    pub fn tag_prefix_64(tag: &str) -> [u8; 64] {
        let tag_hash = Sha256::digest(tag.as_bytes());
        let mut prefix = [0u8; 64];
        prefix[0..32].copy_from_slice(&tag_hash);
        prefix[32..64].copy_from_slice(&tag_hash);
        prefix
    }

    /// Emits Bitcoin Script that computes `TaggedHash(tag, msg)` for `msg` on top of the stack.
    ///
    /// Stack before: `[..., msg]` (must satisfy `msg.len() <= 456`)
    /// Stack after:  `[..., tagged_hash_32b]`
    pub fn emit_tagged_hash(builder: &mut ScriptBuilder, tag: &str) {
        let prefix = Self::tag_prefix_64(tag);
        builder.push_slice(&prefix); // [..., msg, prefix_64]
        builder.op_swap(); // [..., prefix_64, msg]
        builder.op_cat(); // [..., prefix_64 || msg]
        builder.op_sha256(); // [..., tagged_hash_32b]
    }

    /// Emits Bitcoin Script that verifies `TaggedHash(tag, msg) == expected_hash`.
    ///
    /// Stack before: `[..., msg]`
    /// Stack after:  `[..., 1]` (or fails via `OP_EQUALVERIFY`)
    pub fn emit_tagged_hash_verify(
        builder: &mut ScriptBuilder,
        tag: &str,
        expected_hash: &[u8; 32],
    ) {
        Self::emit_tagged_hash(builder, tag);
        builder.push_slice(expected_hash);
        builder.op_equalverify();
        builder.push_int(1);
    }

    /// Reference computation matching `emit_tagged_hash`
    pub fn compute(tag: &str, msg: &[u8]) -> [u8; 32] {
        tagged_hash(tag, msg)
    }
}

/// BIP-341 Taproot Tree & Tweak Introspection Gadgets via OP_CAT.
pub struct TaprootTweakScript;

impl TaprootTweakScript {
    /// Encodes the BIP-341 TapLeaf header: `leaf_version || compact_size(script_len)`.
    pub fn encode_tapleaf_header(leaf_version: u8, script_len: usize) -> Vec<u8> {
        let mut header = Vec::with_capacity(6);
        header.push(leaf_version);
        if script_len < 0xfd {
            header.push(script_len as u8);
        } else if script_len <= 0xffff {
            header.push(0xfd);
            header.extend_from_slice(&(script_len as u16).to_le_bytes());
        } else {
            header.push(0xfe);
            header.extend_from_slice(&(script_len as u32).to_le_bytes());
        }
        header
    }

    /// Emits Bitcoin Script that computes `TaggedHash("TapLeaf", header || script)`.
    ///
    /// Stack before: `[..., tapleaf_header, script_bytes]`
    /// Stack after:  `[..., tapleaf_hash_32b]`
    pub fn emit_tap_leaf_hash(builder: &mut ScriptBuilder) {
        builder.op_cat(); // [..., header || script_bytes]
        TaggedHashScript::emit_tagged_hash(builder, "TapLeaf");
    }

    /// Emits Bitcoin Script that computes `TaggedHash("TapBranch", left || right)`
    /// for two lexicographically ordered 32-byte child hashes.
    ///
    /// Stack before: `[..., left_32b, right_32b]`
    /// Stack after:  `[..., tapbranch_hash_32b]`
    pub fn emit_tap_branch_hash(builder: &mut ScriptBuilder) {
        builder.op_cat(); // [..., left || right] (64 bytes)
        TaggedHashScript::emit_tagged_hash(builder, "TapBranch");
    }

    /// Emits Bitcoin Script that computes `TaggedHash("TapTweak", internal_pubkey || merkle_root)`.
    ///
    /// Stack before: `[..., internal_pubkey_32b, merkle_root_32b]`
    /// Stack after:  `[..., taptweak_32b]`
    pub fn emit_tap_tweak(builder: &mut ScriptBuilder) {
        builder.op_cat(); // [..., internal_pubkey || merkle_root] (64 bytes)
        TaggedHashScript::emit_tagged_hash(builder, "TapTweak");
    }

    /// Emits Bitcoin Script that verifies a Taproot Merkle path from a TapLeaf to `expected_root`.
    ///
    /// Witness Stack (bottom to top):
    /// `[tapleaf_header, script_bytes, sibling_0, is_right_0, ..., sibling_{d-1}, is_right_{d-1}]`
    /// where `is_right_i == 0` means current node is on the left (`curr || sibling`),
    /// and `is_right_i == 1` means current node is on the right (`sibling || curr`).
    pub fn emit_tap_tree_inclusion_verify(
        builder: &mut ScriptBuilder,
        depth: usize,
        expected_root: &[u8; 32],
    ) {
        // Stash all (sibling, is_right) pairs on altstack? Better: put leaf at bottom,
        // wait: if witness is `[sibling_{d-1}, is_right_{d-1}, ..., sibling_0, is_right_0, tapleaf_header, script_bytes]`
        // then `emit_tap_leaf_hash` leaves `curr_hash` on top, and each `(is_right_i, sibling_i)` is right below it!
        Self::emit_tap_leaf_hash(builder); // [..., sibling_0, is_right_0, curr_hash]

        for _ in 0..depth {
            // Stack: [..., sibling, is_right, curr_hash]
            builder.op_swap(); // [..., sibling, curr_hash, is_right]
            builder.op_if();
            // is_right == 1: sibling || curr_hash
            builder.op_cat();
            builder.op_else();
            // is_right == 0: curr_hash || sibling
            builder.op_swap();
            builder.op_cat();
            builder.op_endif();

            TaggedHashScript::emit_tagged_hash(builder, "TapBranch");
        }

        builder.push_slice(expected_root);
        builder.op_equalverify();
        builder.push_int(1);
    }

    /// Prepares witness stack for `emit_tap_tree_inclusion_verify`.
    /// `path` is ordered from leaf-level (`0`) to root-level (`depth - 1`).
    pub fn create_tap_tree_inclusion_witness(
        leaf_version: u8,
        script: &[u8],
        path: &[([u8; 32], bool)],
    ) -> Vec<Vec<u8>> {
        let mut witness = Vec::with_capacity(2 + path.len() * 2);
        for &(sibling, is_right) in path.iter().rev() {
            witness.push(sibling.to_vec());
            witness.push(if is_right { vec![1] } else { vec![] });
        }
        witness.push(Self::encode_tapleaf_header(leaf_version, script.len()));
        witness.push(script.to_vec());
        witness
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::Vm;

    #[test]
    fn test_tagged_hash_script_matches_bip340() {
        let msg = b"katamoto-bip347-op-cat";
        let expected = tagged_hash("TapSighash", msg);

        let mut builder = ScriptBuilder::new();
        TaggedHashScript::emit_tagged_hash_verify(&mut builder, "TapSighash", &expected);

        let mut vm = Vm::with_witness(vec![msg.to_vec()]);
        let ok = vm.execute(builder.as_bytes()).expect("TaggedHash script failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);

        // Tampered message must fail
        let mut vm_bad = Vm::with_witness(vec![b"tampered-message".to_vec()]);
        assert!(vm_bad.execute(builder.as_bytes()).is_err());
    }

    #[test]
    fn test_tap_leaf_branch_and_tweak_in_vm() {
        let script = vec![0x51, 0x20, 0xaa, 0xbb, 0xcc];
        let header = TaprootTweakScript::encode_tapleaf_header(0xc0, script.len());

        let mut leaf_preimage = header.clone();
        leaf_preimage.extend_from_slice(&script);
        let expected_leaf = tagged_hash("TapLeaf", &leaf_preimage);

        let sibling = [0x42u8; 32];
        // Suppose expected_leaf <= sibling or not, test TapBranch
        let mut branch_preimage = Vec::with_capacity(64);
        let is_right = expected_leaf > sibling;
        if is_right {
            branch_preimage.extend_from_slice(&sibling);
            branch_preimage.extend_from_slice(&expected_leaf);
        } else {
            branch_preimage.extend_from_slice(&expected_leaf);
            branch_preimage.extend_from_slice(&sibling);
        }
        let expected_root = tagged_hash("TapBranch", &branch_preimage);

        let mut builder = ScriptBuilder::new();
        TaprootTweakScript::emit_tap_tree_inclusion_verify(&mut builder, 1, &expected_root);

        let witness = TaprootTweakScript::create_tap_tree_inclusion_witness(
            0xc0,
            &script,
            &[(sibling, is_right)],
        );
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("TapTree inclusion failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_tap_tweak_computation_in_vm() {
        let internal_pk = [0x11u8; 32];
        let merkle_root = [0x22u8; 32];
        let mut tweak_input = Vec::with_capacity(64);
        tweak_input.extend_from_slice(&internal_pk);
        tweak_input.extend_from_slice(&merkle_root);
        let expected_tweak = tagged_hash("TapTweak", &tweak_input);

        let mut builder = ScriptBuilder::new();
        TaprootTweakScript::emit_tap_tweak(&mut builder);
        builder.push_slice(&expected_tweak);
        builder.op_equalverify();
        builder.push_int(1);

        let mut vm = Vm::with_witness(vec![internal_pk.to_vec(), merkle_root.to_vec()]);
        let ok = vm.execute(builder.as_bytes()).expect("TapTweak script failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }
}
