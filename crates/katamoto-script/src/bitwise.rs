use crate::builder::ScriptBuilder;

/// Precomputed static lookup tables for 4-bit nibble bitwise operations
/// Each table maps `index = 16 * a + b` (where a, b in 0..16) to the 4-bit result.
pub struct BitwiseLookupTable;

impl BitwiseLookupTable {
    /// Generates a 256-byte XOR lookup table for all nibble pairs (a, b) in 0..16
    pub const fn xor_table() -> [u8; 256] {
        let mut table = [0u8; 256];
        let mut a = 0usize;
        while a < 16 {
            let mut b = 0usize;
            while b < 16 {
                table[a * 16 + b] = (a ^ b) as u8;
                b += 1;
            }
            a += 1;
        }
        table
    }

    /// Generates a 256-byte AND lookup table for all nibble pairs (a, b) in 0..16
    pub const fn and_table() -> [u8; 256] {
        let mut table = [0u8; 256];
        let mut a = 0usize;
        while a < 16 {
            let mut b = 0usize;
            while b < 16 {
                table[a * 16 + b] = (a & b) as u8;
                b += 1;
            }
            a += 1;
        }
        table
    }

    /// Generates a 256-byte OR lookup table for all nibble pairs (a, b) in 0..16
    pub const fn or_table() -> [u8; 256] {
        let mut table = [0u8; 256];
        let mut a = 0usize;
        while a < 16 {
            let mut b = 0usize;
            while b < 16 {
                table[a * 16 + b] = (a | b) as u8;
                b += 1;
            }
            a += 1;
        }
        table
    }

    /// Generates a 16-byte NOT lookup table for all nibbles a in 0..16: 15 - a
    pub const fn not_nibble_table() -> [u8; 16] {
        let mut table = [0u8; 16];
        let mut a = 0usize;
        while a < 16 {
            table[a] = (15 - a) as u8;
            a += 1;
        }
        table
    }

    /// Generates witness partition `(prefix, suffix, result_byte)` for index in a 256-byte table
    pub fn create_lookup_witness(table: &[u8; 256], idx: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        assert!(idx < 256, "Lookup index must be in 0..256");
        let prefix = table[..idx].to_vec();
        let suffix = table[(idx + 1)..].to_vec();
        let result = vec![table[idx]];
        (prefix, suffix, result)
    }
}

/// Bitcoin Script gadgets for OP_CAT-based bitwise operations via table lookups
pub struct BitwiseScript;

impl BitwiseScript {
    /// Computes index = 16 * a + b on stack without requiring OP_MUL:
    /// Input Stack: `[a, b]` (with b on top)
    /// Output Stack: `[16 * a + b]`
    ///
    /// Opcode Cost: 9 opcodes
    pub fn emit_nibble_index_calculator(builder: &mut ScriptBuilder) {
        // Stack: [a, b]
        builder.op_swap(); // [b, a]
        // Double a four times: 16 * a
        builder.op_dup(); builder.op_add(); // 2 * a
        builder.op_dup(); builder.op_add(); // 4 * a
        builder.op_dup(); builder.op_add(); // 8 * a
        builder.op_dup(); builder.op_add(); // 16 * a
        builder.op_add(); // 16 * a + b
    }

    /// Emits script that verifies a nibble table lookup: `result = table[expected_idx]`.
    ///
    /// Table is pushed directly as a 256-byte static payload.
    ///
    /// Witness Layout on Entry:
    /// `[expected_idx, prefix, suffix, result_byte]` (result_byte on top of stack)
    ///
    /// Execution & Invariants:
    /// 1. `len(result_byte) == 1` is strictly asserted via `OP_SIZE PUSH(1) OP_EQUALVERIFY`.
    /// 2. `len(prefix) == expected_idx` is strictly asserted.
    /// 3. `prefix || result_byte || suffix == table` is verified via OP_CAT and OP_EQUALVERIFY.
    /// 4. Leaves `result_byte` (1-byte element) on the stack.
    pub fn emit_nibble_lookup_verifier(builder: &mut ScriptBuilder, table: &[u8; 256]) {
        // Stack: [expected_idx, prefix, suffix, result_byte]
        builder.op_size();
        builder.push_int(1);
        builder.op_equalverify(); // asserts len(result_byte) == 1. Stack: [expected_idx, prefix, suffix, result_byte]

        builder.op_toaltstack();  // altstack: [result_byte]. Stack: [expected_idx, prefix, suffix]
        builder.op_toaltstack();  // altstack: [result_byte, suffix]. Stack: [expected_idx, prefix]

        // Stack: [expected_idx, prefix]
        builder.op_size(); // [expected_idx, prefix, len(prefix)]
        builder.op_rot();  // [prefix, len(prefix), expected_idx]
        builder.op_equalverify(); // asserts len(prefix) == expected_idx. Stack: [prefix]

        builder.op_fromaltstack(); // pop suffix -> stack: [prefix, suffix]
        builder.op_fromaltstack(); // pop result_byte -> stack: [prefix, suffix, result_byte]
        builder.op_dup();
        builder.op_toaltstack();   // altstack: [result_byte]. Stack: [prefix, suffix, result_byte]

        builder.op_swap();         // [prefix, result_byte, suffix]
        builder.op_cat();          // [prefix, (result_byte || suffix)]
        builder.op_cat();          // [(prefix || result_byte || suffix)]

        // Reconstructed 256-byte string must exactly equal the static table
        builder.push_slice(table);
        builder.op_equalverify();

        // Retrieve verified result_byte
        builder.op_fromaltstack();
    }

    /// Emits 4-bit nibble NOT operation in 3 opcodes: `15 - a`
    /// Input Stack: `[a]`
    /// Output Stack: `[15 - a]`
    pub fn emit_nibble_not(builder: &mut ScriptBuilder) {
        builder.push_int(15);
        builder.op_swap();
        builder.op_sub();
    }

    /// Emits complete XOR verifier for two 4-bit nibbles:
    /// Input Stack: `[a, b, prefix, suffix, expected_result]`
    /// Asserts that `expected_result == a ^ b` and leaves TRUE (1) on stack.
    pub fn emit_nibble_xor_verifier(builder: &mut ScriptBuilder) {
        let xor_table = BitwiseLookupTable::xor_table();

        // Stack: [a, b, prefix, suffix, expected_result]
        builder.op_toaltstack(); // altstack: [expected_result]
        builder.op_toaltstack(); // altstack: [expected_result, suffix]
        builder.op_toaltstack(); // altstack: [expected_result, suffix, prefix]

        // Main stack: [a, b]
        Self::emit_nibble_index_calculator(builder); // [idx = 16 * a + b]

        builder.op_fromaltstack(); // pop prefix -> stack: [idx, prefix]
        builder.op_fromaltstack(); // pop suffix -> stack: [idx, prefix, suffix]
        builder.op_fromaltstack(); // pop expected_result -> stack: [idx, prefix, suffix, expected_result]

        Self::emit_nibble_lookup_verifier(builder, &xor_table); // leaves verified result_byte (1 byte) on stack

        // Drop verified result and leave TRUE (1)
        builder.op_drop();
        builder.push_int(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::encode_num;
    use crate::Vm;

    #[test]
    fn test_bitwise_lookup_tables_consistency() {
        let xor_t = BitwiseLookupTable::xor_table();
        let and_t = BitwiseLookupTable::and_table();
        let or_t = BitwiseLookupTable::or_table();
        let not_t = BitwiseLookupTable::not_nibble_table();

        for (a, &val) in not_t.iter().enumerate() {
            assert_eq!(val, (15 - a) as u8);
            for b in 0..16 {
                let idx = a * 16 + b;
                assert_eq!(xor_t[idx], (a ^ b) as u8);
                assert_eq!(and_t[idx], (a & b) as u8);
                assert_eq!(or_t[idx], (a | b) as u8);
            }
        }
    }

    #[test]
    fn test_nibble_index_calculator_script() {
        for a in [0i64, 3, 7, 15] {
            for b in [0i64, 5, 10, 15] {
                let expected = 16 * a + b;
                let mut builder = ScriptBuilder::new();
                builder.push_int(a);
                builder.push_int(b);
                BitwiseScript::emit_nibble_index_calculator(&mut builder);

                let mut vm = Vm::new();
                let _ = vm.execute(builder.as_bytes()).expect("Execution failed");
                assert_eq!(vm.stack().last().unwrap(), &encode_num(expected));
            }
        }
    }

    #[test]
    fn test_nibble_lookup_verifier_valid_and_tampered() {
        let xor_table = BitwiseLookupTable::xor_table();

        // Test a = 9 (1001_2), b = 5 (0101_2) -> a ^ b = 12 (1100_2 = 0x0c)
        let a = 9usize;
        let b = 5usize;
        let idx = a * 16 + b;
        let expected_val = (a ^ b) as u8;
        assert_eq!(expected_val, 12);

        let (prefix, suffix, result_byte) = BitwiseLookupTable::create_lookup_witness(&xor_table, idx);
        assert_eq!(result_byte, vec![12]);

        // Stack witness layout: [expected_idx, prefix, suffix, result_byte]
        let witness = vec![
            encode_num(idx as i64),
            prefix.clone(),
            suffix.clone(),
            result_byte.clone(),
        ];

        let mut builder = ScriptBuilder::new();
        BitwiseScript::emit_nibble_lookup_verifier(&mut builder, &xor_table);

        let mut vm = Vm::with_witness(witness);
        let _ = vm.execute(builder.as_bytes()).expect("Valid lookup failed");
        assert_eq!(vm.stack().last().unwrap(), &[12]);

        // Negative test: Tampered result_byte must fail table reconstruction
        let tampered_witness = vec![
            encode_num(idx as i64),
            prefix,
            suffix,
            vec![13], // false result
        ];
        let mut tampered_vm = Vm::with_witness(tampered_witness);
        assert!(tampered_vm.execute(builder.as_bytes()).is_err());
    }

    #[test]
    fn test_nibble_xor_verifier_script() {
        let xor_table = BitwiseLookupTable::xor_table();
        let a = 11usize;
        let b = 6usize;
        let idx = a * 16 + b;

        let (prefix, suffix, result_byte) = BitwiseLookupTable::create_lookup_witness(&xor_table, idx);

        // Stack: [a, b, prefix, suffix, expected_result]
        let witness = vec![
            encode_num(a as i64),
            encode_num(b as i64),
            prefix,
            suffix,
            result_byte,
        ];

        let mut builder = ScriptBuilder::new();
        BitwiseScript::emit_nibble_xor_verifier(&mut builder);

        let mut vm = Vm::with_witness(witness);
        let ok = vm.execute(builder.as_bytes()).expect("XOR verification failed");
        assert!(ok);
        assert_eq!(vm.stack().last().unwrap(), &[1]);
    }

    #[test]
    fn test_nibble_not_script() {
        for a in 0..16i64 {
            let mut builder = ScriptBuilder::new();
            builder.push_int(a);
            BitwiseScript::emit_nibble_not(&mut builder);

            let mut vm = Vm::new();
            let _ = vm.execute(builder.as_bytes()).expect("Execution failed");
            assert_eq!(vm.stack().last().unwrap(), &encode_num(15 - a));
        }
    }
}
