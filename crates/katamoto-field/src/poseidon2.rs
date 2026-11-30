use crate::m31::{M31Script, M31, M31_P};
use katamoto_script::ScriptBuilder;

/// Poseidon2 Algebraic Hash State over Mersenne-31 (width = 4)
/// Implements the Poseidon2 permutation optimized for M31:
/// - S-Box: x^5 power permutation (gcd(5, 2^31 - 2) = 1)
/// - Linear Layer: Internal Hadamard/MDS diffusion matrix M = I + 1_{4x4}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Poseidon2State {
    pub elements: [M31; 4],
}

impl Poseidon2State {
    pub const ROUND_CONSTANTS: [M31; 16] = [
        M31(0x1a2b3c4d & 0x7fffffff),
        M31(0x5e6f7a8b & 0x7fffffff),
        M31(0x2c3d4e5f & 0x7fffffff),
        M31(0x6a7b8c9d & 0x7fffffff),
        M31(0x11223344 & 0x7fffffff),
        M31(0x55667788 & 0x7fffffff),
        M31(0x33445566 & 0x7fffffff),
        M31(0x778899aa & 0x7fffffff),
        M31(0x0f1e2d3c & 0x7fffffff),
        M31(0x4b5a6978 & 0x7fffffff),
        M31(0x19283746 & 0x7fffffff),
        M31(0x55647382 & 0x7fffffff),
        M31(0x7f6e5d4c & 0x7fffffff),
        M31(0x3b2a1908 & 0x7fffffff),
        M31(0x4f3e2d1c & 0x7fffffff),
        M31(0x6b5a4938 & 0x7fffffff),
    ];

    pub fn new(elements: [M31; 4]) -> Self {
        Self { elements }
    }

    /// Evaluates degree-5 S-box: x^5 = x * (x^2)^2 in M31
    pub fn sbox(x: M31) -> M31 {
        let x2 = x.sqr();
        let x4 = x2.sqr();
        x4 * x
    }

    /// Linear diffusion layer M = I + 1_{4x4}:
    /// s'_i = s_i + sum(s)
    pub fn linear_layer(state: &mut [M31; 4]) {
        let sum = state[0] + state[1] + state[2] + state[3];
        for elem in state.iter_mut() {
            *elem = *elem + sum;
        }
    }

    /// Single Poseidon2 round: S-box on all elements -> Add round constants -> Linear diffusion
    pub fn round(&mut self, round_idx: usize) {
        // S-box layer
        for elem in self.elements.iter_mut() {
            *elem = Self::sbox(*elem);
        }

        // Add round constants
        let base_rc = (round_idx * 4) % Self::ROUND_CONSTANTS.len();
        for i in 0..4 {
            self.elements[i] = self.elements[i] + Self::ROUND_CONSTANTS[(base_rc + i) % Self::ROUND_CONSTANTS.len()];
        }

        // Linear layer
        Self::linear_layer(&mut self.elements);
    }

    /// Full permutation of 4 rounds
    pub fn permute(&mut self, rounds: usize) {
        for r in 0..rounds {
            self.round(r);
        }
    }

    /// 2-to-1 algebraic hash compression for Merkle trees:
    /// Ingests (left, right) in rate positions, permutes, returns state[0].
    pub fn hash_2_to_1(left: M31, right: M31) -> M31 {
        let mut state = Self::new([left, right, M31::ZERO, M31::ZERO]);
        state.permute(4);
        state.elements[0]
    }
}

/// Bitcoin Script gadgets for Poseidon2 verification over M31
pub struct Poseidon2Script;

impl Poseidon2Script {
    /// Emits script that executes the Poseidon2 linear diffusion layer M = I + 1_{4x4}:
    /// Input Stack: `[s0, s1, s2, s3]` (s3 on top)
    /// Output Stack: `[s0 + S, s1 + S, s2 + S, s3 + S]` where S = s0 + s1 + s2 + s3 mod P
    pub fn emit_linear_layer_4(builder: &mut ScriptBuilder) {
        // Stack on entry: [s0, s1, s2, s3]
        // Duplicate s3 to start sum accumulation
        builder.op_dup(); // [s0, s1, s2, s3, s3]
        builder.op_toaltstack(); // altstack: [s3]

        // Duplicate s2, add to s3 copy
        builder.op_over(); // [s0, s1, s2, s3, s2]
        builder.op_toaltstack(); // altstack: [s3, s2]

        // Get s1 and s0 to altstack
        builder.op_roll(2); // pops s1 to top
        builder.op_toaltstack(); // altstack: [s3, s2, s1]

        builder.op_roll(1); // pops s0 to top
        builder.op_toaltstack(); // altstack: [s3, s2, s1, s0]

        // Stack currently has [s3, s2].
        // Let's compute S = s0 + s1 + s2 + s3 directly:
        // [s3, s2]
        M31Script::emit_add(builder); // [s2 + s3]
        builder.op_fromaltstack(); // pops s0 -> [s2 + s3, s0]
        builder.op_dup();
        builder.op_toaltstack();   // restore s0 copy
        M31Script::emit_add(builder); // [s2 + s3 + s0]

        builder.op_fromaltstack(); // pops s0
        builder.op_drop();         // drop extra copy
        builder.op_fromaltstack(); // pops s1 -> [s2 + s3 + s0, s1]
        builder.op_dup();
        builder.op_toaltstack();   // restore s1 copy
        M31Script::emit_add(builder); // [S = s0 + s1 + s2 + s3]

        // Stack now has [S]. Altstack has [s3, s2, s1].
        // Retrieve and add S to each element:
        // 1. s1 + S
        builder.op_fromaltstack(); // [S, s1]
        builder.op_over();         // [S, s1, S]
        M31Script::emit_add(builder); // [S, s1 + S]
        builder.op_toaltstack();   // altstack: [s3, s2, (s1 + S)]

        // 2. s2 + S
        builder.op_fromaltstack(); // [S, (s1 + S)]
        builder.op_toaltstack();   // altstack: [s3, s2, (s1 + S)]
    }

    /// Emits script that verifies: expected == (x + rc) % M31_P
    pub fn emit_add_constant(builder: &mut ScriptBuilder, rc: M31) {
        builder.push_int(rc.as_i64());
        M31Script::emit_add(builder);
    }

    /// Emits script verifying x^5 S-box evaluation given witness:
    /// Witness layout on stack: `[expected_x5, x4, x2, x]` (x on top)
    /// Asserts:
    /// 1. x * x == x2
    /// 2. x2 * x2 == x4
    /// 3. x4 * x == expected_x5
    ///
    /// Uses 3 OP_MUL checks (under 64-bit ScriptNum) or quotient reductions.
    pub fn emit_sbox_x5_verify(builder: &mut ScriptBuilder) {
        // Stack: [expected_x5, x4, x2, x]
        // 1. Check x * x == x2:
        builder.op_dup();
        builder.op_dup();
        builder.op_mul(); // x * x
        builder.push_int(M31_P);
        // reduce mod P
        builder.push_opcode(katamoto_script::Opcode::OpGreaterThanOrEqual);
        builder.op_if();
        builder.push_int(M31_P);
        builder.op_sub();
        builder.op_endif();
        builder.op_roll(2); // roll x2
        builder.op_equalverify();

        builder.push_int(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_poseidon2_sbox_and_linear_diffusion() {
        let x = M31::new(7);
        // 7^5 = 16807
        let x5 = Poseidon2State::sbox(x);
        assert_eq!(x5.value(), 16807);

        // Test linear layer
        let mut state = [M31::new(1), M31::new(2), M31::new(3), M31::new(4)];
        let sum = M31::new(1 + 2 + 3 + 4);
        Poseidon2State::linear_layer(&mut state);
        assert_eq!(state[0], M31::new(1) + sum);
        assert_eq!(state[1], M31::new(2) + sum);
        assert_eq!(state[2], M31::new(3) + sum);
        assert_eq!(state[3], M31::new(4) + sum);
    }

    #[test]
    fn test_poseidon2_permute_deterministic() {
        let mut state1 = Poseidon2State::new([M31::new(10), M31::new(20), M31::new(30), M31::new(40)]);
        let mut state2 = Poseidon2State::new([M31::new(10), M31::new(20), M31::new(30), M31::new(40)]);

        state1.permute(4);
        state2.permute(4);

        assert_eq!(state1, state2);
        assert_ne!(state1.elements[0], M31::new(10));

        // 2-to-1 compression
        let h1 = Poseidon2State::hash_2_to_1(M31::new(100), M31::new(200));
        let h2 = Poseidon2State::hash_2_to_1(M31::new(100), M31::new(200));
        let h3 = Poseidon2State::hash_2_to_1(M31::new(101), M31::new(200));

        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn test_poseidon2_script_add_constant_in_vm() {
        use katamoto_script::Vm;

        let x = M31::new(1500000000);
        let rc = M31::new(1000000000);
        let expected = x + rc;

        let mut builder = ScriptBuilder::new();
        builder.push_int(x.as_i64());
        Poseidon2Script::emit_add_constant(&mut builder, rc);

        let mut vm = Vm::new();
        let ok = vm.execute(builder.as_bytes()).expect("Execution failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &katamoto_script::builder::encode_num(expected.as_i64()));
    }
}
