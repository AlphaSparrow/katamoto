use katamoto_field::{M31Script, Poseidon2State, M31};
use katamoto_script::{builder::encode_num, ScriptBuilder};

/// A single step in a Poseidon2-over-M31 algebraic Merkle authentication path.
/// Each node is a single M31 element (4 bytes instead of 32 bytes for SHA-256),
/// yielding an 8x witness size reduction for recursive STARK-in-STARK proofs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Poseidon2MerkleStep {
    pub sibling: M31,
    pub is_right: bool,
}

/// Algebraic Merkle membership proof using Poseidon2 over Mersenne-31.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Poseidon2MerkleProof {
    pub leaf: M31,
    pub steps: Vec<Poseidon2MerkleStep>,
}

/// Binary Algebraic Merkle Tree using 2-to-1 Poseidon2 compression over M31.
#[derive(Debug, Clone)]
pub struct Poseidon2MerkleTree {
    pub leaves: Vec<M31>,
    pub layers: Vec<Vec<M31>>,
}

impl Poseidon2MerkleTree {
    /// Builds a Poseidon2 Merkle tree from a power-of-2 number of `M31` leaves.
    pub fn new(leaves: Vec<M31>) -> Self {
        assert!(!leaves.is_empty(), "Poseidon2MerkleTree requires at least 1 leaf");
        assert!(
            leaves.len().is_power_of_two(),
            "Leaf count must be a power of 2 (got {})",
            leaves.len()
        );

        let mut layers = Vec::new();
        layers.push(leaves.clone());

        let mut current = leaves.clone();
        while current.len() > 1 {
            let mut next = Vec::with_capacity(current.len() / 2);
            for pair in current.as_chunks::<2>().0 {
                next.push(Poseidon2State::hash_2_to_1(pair[0], pair[1]));
            }
            layers.push(next.clone());
            current = next;
        }

        Self { leaves, layers }
    }

    /// Returns the single M31 root of the algebraic Merkle tree.
    pub fn root(&self) -> M31 {
        self.layers.last().unwrap()[0]
    }

    /// Returns the depth (number of hashing layers) of the tree.
    pub fn depth(&self) -> usize {
        self.layers.len() - 1
    }

    /// Generates an algebraic Merkle inclusion proof for `index`.
    pub fn prove(&self, mut index: usize) -> Poseidon2MerkleProof {
        assert!(index < self.leaves.len(), "Leaf index out of bounds");
        let leaf = self.leaves[index];
        let mut steps = Vec::with_capacity(self.depth());

        for layer in &self.layers[..self.layers.len() - 1] {
            let is_right = index % 2 == 1;
            let sibling_idx = if is_right { index - 1 } else { index + 1 };
            steps.push(Poseidon2MerkleStep {
                sibling: layer[sibling_idx],
                is_right,
            });
            index /= 2;
        }

        Poseidon2MerkleProof { leaf, steps }
    }

    /// Verifies a `Poseidon2MerkleProof` against `expected_root` in native Rust.
    pub fn verify(expected_root: M31, proof: &Poseidon2MerkleProof) -> bool {
        let mut curr = proof.leaf;
        for step in &proof.steps {
            curr = if step.is_right {
                Poseidon2State::hash_2_to_1(step.sibling, curr)
            } else {
                Poseidon2State::hash_2_to_1(curr, step.sibling)
            };
        }
        curr == expected_root
    }

    /// Compares witness byte size of a Poseidon2 M31 path vs a standard SHA-256 Merkle path.
    /// Returns `(poseidon2_bytes, sha256_bytes)`.
    pub fn witness_bytes_comparison(&self) -> (usize, usize) {
        let d = self.depth();
        // Poseidon2: leaf (4B) + depth * 4B sibling
        let p2_bytes = 4 + d * 4;
        // SHA-256: leaf (32B) + depth * 32B sibling
        let sha_bytes = 32 + d * 32;
        (p2_bytes, sha_bytes)
    }
}

/// Bitcoin Script Gadgets for Poseidon2 Algebraic Merkle Verification.
pub struct Poseidon2MerkleScript;

impl Poseidon2MerkleScript {
    /// Emits Bitcoin Script verifying one Poseidon2 linear diffusion layer `s' = M * s`
    /// for a 4-element M31 state `[s0, s1, s2, s3]` against expected `[e0, e1, e2, e3]`.
    ///
    /// Witness Stack: `[s0, s1, s2, s3]`
    pub fn emit_linear_layer_verify(builder: &mut ScriptBuilder, expected: &[M31; 4]) {
        // Stack: [s0, s1, s2, s3] -> compute S = s0 + s1 + s2 + s3 (mod P)
        builder.op_pick(3); // [s0, s1, s2, s3, s0]
        builder.op_pick(3); // [s0, s1, s2, s3, s0, s1]
        M31Script::emit_add(builder); // [s0, s1, s2, s3, s0+s1]
        builder.op_pick(2); // [s0, s1, s2, s3, s0+s1, s2]
        M31Script::emit_add(builder); // [s0, s1, s2, s3, s0+s1+s2]
        builder.op_pick(1); // [s0, s1, s2, s3, s0+s1+s2, s3]
        M31Script::emit_add(builder); // [s0, s1, s2, s3, S]

        // Compute s3+S, s2+S, s1+S and stash on altstack, then s0+S
        for _ in 0..3 {
            builder.op_swap(); // [..., S, s_i]
            builder.op_over(); // [..., S, s_i, S]
            M31Script::emit_add(builder); // [..., S, s_i + S]
            builder.op_toaltstack(); // [..., S]
        }
        M31Script::emit_add(builder); // [s0 + S]
        for _ in 0..3 {
            builder.op_fromaltstack();
        }
        // Stack: [s0+S, s1+S, s2+S, s3+S] (s3+S on top)
        for elem in expected.iter().rev() {
            builder.push_int(elem.as_i64());
            builder.op_equalverify();
        }
        builder.push_int(1);
    }

    /// Prepares witness stack for `emit_linear_layer_verify`.
    pub fn create_linear_layer_witness(state: &[M31; 4]) -> Vec<Vec<u8>> {
        state.iter().map(|e| encode_num(e.as_i64())).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use katamoto_script::Vm;

    #[test]
    fn test_poseidon2_merkle_tree_prove_and_verify() {
        let leaves: Vec<M31> = (0..16).map(|i| M31::new(i * 1337 + 7)).collect();
        let tree = Poseidon2MerkleTree::new(leaves);
        assert_eq!(tree.depth(), 4);

        let root = tree.root();
        for idx in 0..16 {
            let proof = tree.prove(idx);
            assert!(Poseidon2MerkleTree::verify(root, &proof));

            // Tampered leaf must fail
            let mut bad_proof = proof.clone();
            bad_proof.leaf = bad_proof.leaf + M31::ONE;
            assert!(!Poseidon2MerkleTree::verify(root, &bad_proof));
        }

        let (p2_bytes, sha_bytes) = tree.witness_bytes_comparison();
        assert_eq!(p2_bytes * 8, sha_bytes);
    }

    #[test]
    fn test_poseidon2_merkle_linear_layer_in_vm() {
        let left = M31::new(1001);
        let right = M31::new(2002);
        let mut state = [left, right, M31::ZERO, M31::ZERO];
        Poseidon2State::linear_layer(&mut state);

        let mut builder = ScriptBuilder::new();
        Poseidon2MerkleScript::emit_linear_layer_verify(&mut builder, &state);

        let witness = Poseidon2MerkleScript::create_linear_layer_witness(&[
            left,
            right,
            M31::ZERO,
            M31::ZERO,
        ]);
        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("Poseidon2 linear layer failed in VM");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }
}
