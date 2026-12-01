use katamoto_field::{qm31::QM31Script, M31Script, M31, QM31};
use katamoto_script::{builder::encode_num, ScriptBuilder};

/// Boundary constraint on a state machine trace column:
///   column[step] == expected_value
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundaryConstraint {
    pub column_index: usize,
    pub step: usize,
    pub expected_value: M31,
}

impl BoundaryConstraint {
    pub fn new(column_index: usize, step: usize, expected_value: M31) -> Self {
        Self {
            column_index,
            step,
            expected_value,
        }
    }

    /// Emits Bitcoin Script that checks whether the witness claimed value matches expected_value:
    ///
    /// Expected Witness Stack: `[claimed_boundary_value]`
    pub fn emit_verifier(builder: &mut ScriptBuilder, expected_value: M31) {
        builder.push_int(expected_value.as_i64());
        builder.op_equalverify();
        builder.push_int(1); // leaves TRUE
    }

    /// Emits script that verifies two boundary conditions (initial and terminal):
    /// Expected Witness Stack: `[initial_val, terminal_val]`
    pub fn emit_double_verifier(
        builder: &mut ScriptBuilder,
        initial_val: M31,
        terminal_val: M31,
    ) {
        // Top of stack is terminal_val
        builder.push_int(terminal_val.as_i64());
        builder.op_equalverify();
        // Next is initial_val
        builder.push_int(initial_val.as_i64());
        builder.op_equalverify();
        builder.push_int(1); // leaves TRUE
    }

    pub fn create_witness(value: M31) -> Vec<Vec<u8>> {
        vec![encode_num(value.as_i64())]
    }

    pub fn create_double_witness(initial_val: M31, terminal_val: M31) -> Vec<Vec<u8>> {
        vec![
            encode_num(initial_val.as_i64()),
            encode_num(terminal_val.as_i64()),
        ]
    }
}

/// Transition constraint for Fibonacci state machine:
///   F_{i+2} == (F_{i+1} + F_i) mod M31_P
pub struct FibonacciTransition;

impl FibonacciTransition {
    /// Emits Bitcoin Script that verifies a single Fibonacci transition step:
    ///
    /// Expected Witness Stack: `[f_next2, f_curr, f_next1]`
    /// Execution:
    /// 1. f_curr + f_next1 via M31Script::emit_add -> [f_next2, (f_curr + f_next1)%P]
    /// 2. op_equalverify -> confirms f_next2 == (f_curr + f_next1)%P
    /// 3. leaves TRUE (1) on stack
    pub fn emit_verifier(builder: &mut ScriptBuilder) {
        // Stack: [f_next2, f_curr, f_next1]
        M31Script::emit_add(builder); // stack: [f_next2, (f_curr + f_next1)%P]
        builder.op_equalverify();
        builder.push_int(1);
    }

    /// Prepares witness for a Fibonacci transition step
    pub fn create_witness(f_curr: M31, f_next1: M31, f_next2: M31) -> Vec<Vec<u8>> {
        vec![
            encode_num(f_next2.as_i64()),
            encode_num(f_curr.as_i64()),
            encode_num(f_next1.as_i64()),
        ]
    }
}

/// Precomputed or fixed table for Logarithmic Derivative Lookups (LogUp)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogUpTable {
    pub name: &'static str,
    pub entries: Vec<M31>,
}

impl LogUpTable {
    pub fn new(name: &'static str, entries: Vec<M31>) -> Self {
        Self { name, entries }
    }

    /// 8-bit range table: entries 0..255
    pub fn range_8bit() -> Self {
        let entries = (0..256).map(|i| M31::new(i as u64)).collect();
        Self::new("range_8bit", entries)
    }

    /// 16-bit range table: entries 0..65535
    pub fn range_16bit() -> Self {
        let entries = (0..65536).map(|i| M31::new(i as u64)).collect();
        Self::new("range_16bit", entries)
    }

    /// 8-bit XOR table: triples (a, b, a ^ b)
    pub fn xor_8bit_table() -> Vec<(u8, u8, u8)> {
        let mut triples = Vec::with_capacity(256 * 256);
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                triples.push((a, b, a ^ b));
            }
        }
        triples
    }

    /// 8-bit AND table: triples (a, b, a & b)
    pub fn and_8bit_table() -> Vec<(u8, u8, u8)> {
        let mut triples = Vec::with_capacity(256 * 256);
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                triples.push((a, b, a & b));
            }
        }
        triples
    }
}

/// LogUp Running-Sum Column Step over quartic extension field QM31
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogUpStep {
    pub prev_accum: QM31,
    pub curr_accum: QM31,
    pub input_val: M31,
    pub table_val: M31,
    pub multiplicity: M31,
    pub gamma: QM31,
}

impl LogUpStep {
    pub fn new(
        prev_accum: QM31,
        input_val: M31,
        table_val: M31,
        multiplicity: M31,
        gamma: QM31,
    ) -> Self {
        let gamma_m31_in = QM31::from_m31(input_val, M31::ZERO, M31::ZERO, M31::ZERO);
        let gamma_m31_tbl = QM31::from_m31(table_val, M31::ZERO, M31::ZERO, M31::ZERO);

        let d_f = (gamma - gamma_m31_in).inv().expect("gamma cannot equal input");
        let d_t = (gamma - gamma_m31_tbl).inv().expect("gamma cannot equal table entry");

        let mult_qm31 = QM31::from_m31(multiplicity, M31::ZERO, M31::ZERO, M31::ZERO);
        let delta = d_f - (mult_qm31 * d_t);
        let curr_accum = prev_accum + delta;

        Self {
            prev_accum,
            curr_accum,
            input_val,
            table_val,
            multiplicity,
            gamma,
        }
    }

    /// Decomposes the LogUp fractional step into linear polynomial equality:
    ///   LHS = (A_{k+1} - A_k) * (gamma - f_k) * (gamma - t_k)
    ///   RHS = (gamma - t_k) - multiplicity * (gamma - f_k)
    ///   LHS == RHS (over QM31)
    pub fn decompose(&self) -> (QM31, QM31) {
        let gamma_f = QM31::from_m31(self.input_val, M31::ZERO, M31::ZERO, M31::ZERO);
        let gamma_t = QM31::from_m31(self.table_val, M31::ZERO, M31::ZERO, M31::ZERO);
        let d_f = self.gamma - gamma_f;
        let d_t = self.gamma - gamma_t;

        let delta_a = self.curr_accum - self.prev_accum;
        let lhs = delta_a * d_f * d_t;

        let mult_qm31 = QM31::from_m31(self.multiplicity, M31::ZERO, M31::ZERO, M31::ZERO);
        let rhs = d_t - (mult_qm31 * d_f);

        (lhs, rhs)
    }
}

/// Bitcoin Script Gadget for LogUp Lookup Verification
pub struct LogUpScript;

impl LogUpScript {
    /// Emits Bitcoin Script that validates equality of QM31 LogUp polynomial components:
    /// Stack input: `[expected_LHS (4 items), actual_RHS (4 items)]`
    pub fn emit_qm31_verifier(builder: &mut ScriptBuilder) {
        QM31Script::emit_equalverify(builder);
    }

    /// Prepares witness for QM31 LogUp step verification
    pub fn create_qm31_witness(lhs: QM31, rhs: QM31) -> Vec<Vec<u8>> {
        let lhs_arr = lhs.to_array();
        let rhs_arr = rhs.to_array();
        let mut wit = Vec::with_capacity(8);
        for elem in &lhs_arr {
            wit.push(encode_num(elem.as_i64()));
        }
        for elem in &rhs_arr {
            wit.push(encode_num(elem.as_i64()));
        }
        wit
    }
}

/// Multi-Table LogUp Step supporting simultaneous lookups across multiple tables
/// with domain-separated table IDs and fractional multiplicities over QM31.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiTableLogUpStep {
    pub prev_accum: QM31,
    pub curr_accum: QM31,
    pub table_1_id: M31,
    pub val_1: M31,
    pub mult_1: M31,
    pub table_2_id: M31,
    pub val_2: M31,
    pub mult_2: M31,
    pub gamma: QM31,
    pub beta: QM31,
}

impl MultiTableLogUpStep {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        prev_accum: QM31,
        table_1_id: M31,
        val_1: M31,
        mult_1: M31,
        table_2_id: M31,
        val_2: M31,
        mult_2: M31,
        gamma: QM31,
        beta: QM31,
    ) -> Self {
        let t1_qm31 = QM31::from_m31(table_1_id, M31::ZERO, M31::ZERO, M31::ZERO);
        let v1_qm31 = QM31::from_m31(val_1, M31::ZERO, M31::ZERO, M31::ZERO);
        let term_1 = (t1_qm31 * beta) + v1_qm31;
        let d1 = (gamma - term_1).inv().expect("gamma cannot equal table 1 term");

        let t2_qm31 = QM31::from_m31(table_2_id, M31::ZERO, M31::ZERO, M31::ZERO);
        let v2_qm31 = QM31::from_m31(val_2, M31::ZERO, M31::ZERO, M31::ZERO);
        let term_2 = (t2_qm31 * beta) + v2_qm31;
        let d2 = (gamma - term_2).inv().expect("gamma cannot equal table 2 term");

        let m1_qm31 = QM31::from_m31(mult_1, M31::ZERO, M31::ZERO, M31::ZERO);
        let m2_qm31 = QM31::from_m31(mult_2, M31::ZERO, M31::ZERO, M31::ZERO);

        let delta = (m1_qm31 * d1) + (m2_qm31 * d2);
        let curr_accum = prev_accum + delta;

        Self {
            prev_accum,
            curr_accum,
            table_1_id,
            val_1,
            mult_1,
            table_2_id,
            val_2,
            mult_2,
            gamma,
            beta,
        }
    }

    /// Decomposes multi-table LogUp fractional step into linear polynomial equality:
    ///   LHS = (A_{k+1} - A_k) * D1 * D2
    ///   RHS = m1 * D2 + m2 * D1
    ///   LHS == RHS (over QM31)
    pub fn decompose(&self) -> (QM31, QM31) {
        let t1_qm31 = QM31::from_m31(self.table_1_id, M31::ZERO, M31::ZERO, M31::ZERO);
        let v1_qm31 = QM31::from_m31(self.val_1, M31::ZERO, M31::ZERO, M31::ZERO);
        let term_1 = (t1_qm31 * self.beta) + v1_qm31;
        let d1 = self.gamma - term_1;

        let t2_qm31 = QM31::from_m31(self.table_2_id, M31::ZERO, M31::ZERO, M31::ZERO);
        let v2_qm31 = QM31::from_m31(self.val_2, M31::ZERO, M31::ZERO, M31::ZERO);
        let term_2 = (t2_qm31 * self.beta) + v2_qm31;
        let d2 = self.gamma - term_2;

        let delta_a = self.curr_accum - self.prev_accum;
        let lhs = delta_a * d1 * d2;

        let m1_qm31 = QM31::from_m31(self.mult_1, M31::ZERO, M31::ZERO, M31::ZERO);
        let m2_qm31 = QM31::from_m31(self.mult_2, M31::ZERO, M31::ZERO, M31::ZERO);
        let rhs = (m1_qm31 * d2) + (m2_qm31 * d1);

        (lhs, rhs)
    }
}

/// Record of a single memory access event in a zkVM execution or sorted memory trace
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryAccessRecord {
    pub cycle: M31,
    pub address: M31,
    pub value: M31,
    pub is_write: bool,
}

impl MemoryAccessRecord {
    pub fn new(cycle: u32, address: u32, value: u32, is_write: bool) -> Self {
        Self {
            cycle: M31::new(cycle as u64),
            address: M31::new(address as u64),
            value: M31::new(value as u64),
            is_write,
        }
    }
}

/// Verifier gadget for read-after-write memory consistency in a sorted memory trace
pub struct MemoryConsistencyVerifier;

impl MemoryConsistencyVerifier {
    /// Evaluates read-after-write consistency rule in native Rust:
    /// - If same address: cycle must strictly increase; and if current access is a read, value must equal previous value.
    /// - If different address: current address must strictly exceed previous address.
    pub fn verify_transition(prev: &MemoryAccessRecord, curr: &MemoryAccessRecord) -> bool {
        if curr.address == prev.address {
            if curr.cycle.value() <= prev.cycle.value() {
                return false;
            }
            if !curr.is_write && curr.value != prev.value {
                return false;
            }
            true
        } else {
            curr.address.value() > prev.address.value()
        }
    }

    /// Emits Bitcoin Script that verifies sorted read-after-write memory transition:
    ///
    /// Witness Stack (bottom to top):
    /// `[addr_prev, cycle_prev, val_prev, addr_curr, cycle_curr, val_curr, is_write_curr]`
    pub fn emit_verifier(builder: &mut ScriptBuilder) {
        // Stack: [addr_p (6), cycle_p (5), val_p (4), addr_c (3), cycle_c (2), val_c (1), is_w_c (0)]
        // Stash is_w_c on altstack
        builder.op_toaltstack(); // alt: [is_w_c]
        // Stack: [addr_p, cycle_p, val_p, addr_c, cycle_c, val_c]

        // Compare addr_c and addr_p
        builder.op_pick(2); // push addr_c
        builder.op_pick(6); // push addr_p
        builder.op_num_equal(); // [..., is_same_addr]

        builder.op_if();
        // SAME ADDRESS CASE:
        // 1. Must satisfy cycle_c > cycle_p
        builder.op_pick(4); // cycle_p
        builder.op_pick(2); // cycle_c
        builder.op_less_than(); // cycle_p < cycle_c
        builder.op_verify();

        // 2. If is_w_c == 0 (read), must satisfy val_c == val_p
        builder.op_fromaltstack(); // [..., is_w_c]
        builder.op_if();
        // is_w_c == 1 (write): any new value is allowed
        builder.op_else();
        // is_w_c == 0 (read): val_c must equal val_p
        builder.op_pick(0); // val_c
        builder.op_pick(4); // val_p (at index 3, shifted to 4 by picking val_c)
        builder.op_num_equalverify();
        builder.op_endif();

        builder.op_else();
        // DIFFERENT ADDRESS CASE:
        // Must satisfy addr_c > addr_p
        builder.op_pick(5); // addr_p
        builder.op_pick(3); // addr_c
        builder.op_less_than(); // addr_p < addr_c
        builder.op_verify();

        // Clean up altstack
        builder.op_fromaltstack();
        builder.op_drop();
        builder.op_endif();

        // Clean up original 6 stack items
        for _ in 0..6 {
            builder.op_drop();
        }

        // Leave TRUE (1) on stack
        builder.push_int(1);
    }

    /// Prepares witness elements for memory consistency transition verification
    pub fn create_witness(prev: &MemoryAccessRecord, curr: &MemoryAccessRecord) -> Vec<Vec<u8>> {
        vec![
            encode_num(prev.address.as_i64()),
            encode_num(prev.cycle.as_i64()),
            encode_num(prev.value.as_i64()),
            encode_num(curr.address.as_i64()),
            encode_num(curr.cycle.as_i64()),
            encode_num(curr.value.as_i64()),
            encode_num(if curr.is_write { 1 } else { 0 }),
        ]
    }
}

/// LogUp multiset equality step tying execution trace memory accesses to sorted memory trace over QM31.
///
/// In LogUp, the fractional term for memory access (cycle, addr, val) with challenge points (gamma, beta) is:
///   compressed = addr + beta * val + beta^2 * cycle
///   term = multiplicity / (gamma - compressed)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryLogUpStep {
    pub prev_accum: QM31,
    pub curr_accum: QM31,
    pub record: MemoryAccessRecord,
    pub multiplicity: M31,
    pub gamma: QM31,
    pub beta: QM31,
}

impl MemoryLogUpStep {
    pub fn new(
        prev_accum: QM31,
        record: MemoryAccessRecord,
        multiplicity: M31,
        gamma: QM31,
        beta: QM31,
    ) -> Self {
        let addr_qm = QM31::from_m31(record.address, M31::ZERO, M31::ZERO, M31::ZERO);
        let val_qm = QM31::from_m31(record.value, M31::ZERO, M31::ZERO, M31::ZERO);
        let cycle_qm = QM31::from_m31(record.cycle, M31::ZERO, M31::ZERO, M31::ZERO);

        let beta_sq = beta * beta;
        let compressed = addr_qm + (beta * val_qm) + (beta_sq * cycle_qm);
        let denom = (gamma - compressed).inv().expect("gamma cannot equal compressed memory tuple");

        let mult_qm = QM31::from_m31(multiplicity, M31::ZERO, M31::ZERO, M31::ZERO);
        let delta = mult_qm * denom;
        let curr_accum = prev_accum + delta;

        Self {
            prev_accum,
            curr_accum,
            record,
            multiplicity,
            gamma,
            beta,
        }
    }

    /// Decomposes the rational step into polynomial equality:
    ///   (curr_accum - prev_accum) * (gamma - compressed) == multiplicity
    pub fn decompose(&self) -> (QM31, QM31) {
        let addr_qm = QM31::from_m31(self.record.address, M31::ZERO, M31::ZERO, M31::ZERO);
        let val_qm = QM31::from_m31(self.record.value, M31::ZERO, M31::ZERO, M31::ZERO);
        let cycle_qm = QM31::from_m31(self.record.cycle, M31::ZERO, M31::ZERO, M31::ZERO);

        let beta_sq = self.beta * self.beta;
        let compressed = addr_qm + (self.beta * val_qm) + (beta_sq * cycle_qm);
        let denom = self.gamma - compressed;

        let delta_accum = self.curr_accum - self.prev_accum;
        let lhs = delta_accum * denom;
        let rhs = QM31::from_m31(self.multiplicity, M31::ZERO, M31::ZERO, M31::ZERO);

        (lhs, rhs)
    }
}

/// Record of register state transition at a specific cycle in the zkVM trace
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterAccessRecord {
    pub cycle: M31,
    pub reg_idx: M31,
    pub prev_value: M31,
    pub new_value: M31,
}

impl RegisterAccessRecord {
    pub fn new(cycle: u32, reg_idx: u32, prev_value: u32, new_value: u32) -> Self {
        Self {
            cycle: M31::new(cycle as u64),
            reg_idx: M31::new(reg_idx as u64),
            prev_value: M31::new(prev_value as u64),
            new_value: M31::new(new_value as u64),
        }
    }
}

/// Permutation argument checking consistency of register transitions across CPU cycles
pub struct RegisterPermutationArgument;

impl RegisterPermutationArgument {
    /// Verifies the x0 register invariant: register index 0 is permanently zero
    pub fn verify_x0_invariant(record: &RegisterAccessRecord) -> bool {
        if record.reg_idx.value() == 0 {
            record.prev_value.value() == 0 && record.new_value.value() == 0
        } else {
            true
        }
    }

    /// Emits Bitcoin Script that enforces the x0 register invariant:
    /// Stack: `[reg_idx, new_value]` -> leaves TRUE (1) on stack
    pub fn emit_x0_invariant_verifier(builder: &mut ScriptBuilder) {
        // Stack: [reg_idx, new_value]
        builder.op_over(); // [reg_idx, new_value, reg_idx]
        builder.push_int(0);
        builder.op_num_equal(); // [reg_idx, new_value, is_x0]
        builder.op_if();
        // If reg_idx == 0, new_value must be 0
        builder.op_dup();
        builder.push_int(0);
        builder.op_num_equalverify();
        builder.op_endif();
        builder.op_2drop();
        builder.push_int(1);
    }

    /// Prepares witness elements for x0 register invariant verification
    pub fn create_x0_witness(record: &RegisterAccessRecord) -> Vec<Vec<u8>> {
        vec![
            encode_num(record.reg_idx.as_i64()),
            encode_num(record.new_value.as_i64()),
        ]
    }

    /// Computes LogUp telescoping fractional sum for a full sequence of register updates
    /// Demonstrates that the multiset of read states and write states cancel out to zero over QM31.
    pub fn compute_telescoping_sum(
        records: &[RegisterAccessRecord],
        gamma: QM31,
        beta: QM31,
    ) -> QM31 {
        let mut accum = QM31::ZERO;
        for r in records {
            // Write term (+1 multiplicity)
            let w_step = MemoryLogUpStep::new(
                accum,
                MemoryAccessRecord {
                    cycle: r.cycle,
                    address: r.reg_idx,
                    value: r.new_value,
                    is_write: true,
                },
                M31::new(1),
                gamma,
                beta,
            );
            accum = w_step.curr_accum;

            // Read/consume term (-1 multiplicity, represented as M31_P - 1 in field arithmetic)
            let r_step = MemoryLogUpStep::new(
                accum,
                MemoryAccessRecord {
                    cycle: r.cycle,
                    address: r.reg_idx,
                    value: r.new_value,
                    is_write: false,
                },
                M31::new(2147483646), // -1 mod M31_P
                gamma,
                beta,
            );
            accum = r_step.curr_accum;
        }
        accum
    }
}

/// Single step of a PLONKish / Circle STARK Grand-Product Permutation Argument over QM31:
///   Z_{i+1} = Z_i * (f_i + beta * i + gamma) / (g_i + beta * sigma(i) + gamma)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrandProductStep {
    pub prev_z: QM31,
    pub curr_z: QM31,
    pub f_val: M31,
    pub g_val: M31,
    pub index: M31,
    pub permuted_index: M31,
    pub beta: QM31,
    pub gamma: QM31,
}

impl GrandProductStep {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        prev_z: QM31,
        f_val: M31,
        g_val: M31,
        index: M31,
        permuted_index: M31,
        beta: QM31,
        gamma: QM31,
    ) -> Self {
        let f_q = QM31::from_m31(f_val, M31::ZERO, M31::ZERO, M31::ZERO);
        let g_q = QM31::from_m31(g_val, M31::ZERO, M31::ZERO, M31::ZERO);
        let idx_q = QM31::from_m31(index, M31::ZERO, M31::ZERO, M31::ZERO);
        let perm_q = QM31::from_m31(permuted_index, M31::ZERO, M31::ZERO, M31::ZERO);

        let numer = f_q + (beta * idx_q) + gamma;
        let denom = g_q + (beta * perm_q) + gamma;
        let denom_inv = denom.inv().expect("Permutation denominator cannot be zero");
        let curr_z = prev_z * numer * denom_inv;

        Self {
            prev_z,
            curr_z,
            f_val,
            g_val,
            index,
            permuted_index,
            beta,
            gamma,
        }
    }

    /// Linearizes the rational grand-product transition into a degree-2 polynomial equality:
    ///   LHS = Z_{i+1} * (g_i + beta * sigma(i) + gamma)
    ///   RHS = Z_i * (f_i + beta * i + gamma)
    ///   LHS == RHS (over QM31)
    pub fn decompose(&self) -> (QM31, QM31) {
        let f_q = QM31::from_m31(self.f_val, M31::ZERO, M31::ZERO, M31::ZERO);
        let g_q = QM31::from_m31(self.g_val, M31::ZERO, M31::ZERO, M31::ZERO);
        let idx_q = QM31::from_m31(self.index, M31::ZERO, M31::ZERO, M31::ZERO);
        let perm_q = QM31::from_m31(self.permuted_index, M31::ZERO, M31::ZERO, M31::ZERO);

        let numer = f_q + (self.beta * idx_q) + self.gamma;
        let denom = g_q + (self.beta * perm_q) + self.gamma;

        (self.curr_z * denom, self.prev_z * numer)
    }
}

/// Global Copy-Constraint Grand-Product Permutation Argument over QM31.
pub struct GrandProductPermutation;

impl GrandProductPermutation {
    /// Builds the grand-product accumulator trace starting from `Z_0 = 1`.
    pub fn compute_trace(
        source: &[M31],
        target: &[M31],
        sigma: &[usize],
        beta: QM31,
        gamma: QM31,
    ) -> Vec<GrandProductStep> {
        assert_eq!(source.len(), target.len(), "Column lengths must match");
        assert_eq!(source.len(), sigma.len(), "Permutation length must match");

        let mut steps = Vec::with_capacity(source.len());
        let mut z = QM31::ONE;
        for i in 0..source.len() {
            let step = GrandProductStep::new(
                z,
                source[i],
                target[i],
                M31::new(i as u64),
                M31::new(sigma[i] as u64),
                beta,
                gamma,
            );
            z = step.curr_z;
            steps.push(step);
        }
        steps
    }

    /// Returns `true` iff the terminal grand-product accumulator equals `QM31::ONE`.
    pub fn verify_terminal(steps: &[GrandProductStep]) -> bool {
        steps
            .last()
            .map(|s| s.curr_z == QM31::ONE)
            .unwrap_or(false)
    }
}
