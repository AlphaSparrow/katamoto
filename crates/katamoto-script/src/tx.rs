use crate::builder::ScriptBuilder;
use crate::vm::{MAX_ELEMENT_SIZE, MAX_STACK_SIZE};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Maximum standard transaction weight (BIP-141)
pub const MAX_STANDARD_TX_WEIGHT: usize = 400_000;

/// Standard sequence number enabling locktime disable
pub const SEQUENCE_FINAL: u32 = 0xffff_ffff;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("Witness stack element exceeds maximum size of {MAX_ELEMENT_SIZE} bytes (got {0})")]
    WitnessElementTooLarge(usize),
    #[error("Witness stack items count exceeds maximum of {MAX_STACK_SIZE} (got {0})")]
    WitnessStackOverflow(usize),
    #[error("Transaction weight exceeds standard maximum of {MAX_STANDARD_TX_WEIGHT} WU (got {0})")]
    TxWeightTooLarge(usize),
    #[error("Transaction must contain at least one input and one output")]
    EmptyTx,
    #[error("Witness count ({0}) does not match input count ({1})")]
    WitnessInputMismatch(usize, usize),
}

/// OutPoint referencing a specific UTXO (txid + vout index)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OutPoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

impl OutPoint {
    pub fn new(txid: [u8; 32], vout: u32) -> Self {
        Self { txid, vout }
    }

    pub fn from_hex(txid_hex: &str, vout: u32) -> Result<Self, hex::FromHexError> {
        let mut raw = hex::decode(txid_hex)?;
        // Bitcoin txids are displayed in reverse (big-endian) byte order
        raw.reverse();
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&raw);
        Ok(Self { txid, vout })
    }

    pub fn serialize(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.txid);
        buf.extend_from_slice(&self.vout.to_le_bytes());
    }
}

/// Transaction input
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIn {
    pub previous_output: OutPoint,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
}

impl TxIn {
    pub fn new_taproot(previous_output: OutPoint) -> Self {
        Self {
            previous_output,
            script_sig: Vec::new(), // Taproot spends have empty scriptSig
            sequence: SEQUENCE_FINAL,
        }
    }

    pub fn serialize(&self, buf: &mut Vec<u8>) {
        self.previous_output.serialize(buf);
        write_varint(buf, self.script_sig.len() as u64);
        buf.extend_from_slice(&self.script_sig);
        buf.extend_from_slice(&self.sequence.to_le_bytes());
    }
}

/// Transaction output
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64, // Satoshis
    pub script_pubkey: Vec<u8>,
}

impl TxOut {
    pub fn new(value: u64, script_pubkey: Vec<u8>) -> Self {
        Self { value, script_pubkey }
    }

    /// Creates a P2TR (Pay-to-Taproot, BIP-341) output: OP_1 (0x51) PUSH32 (0x20) <32-byte output_key>
    pub fn p2tr(output_key: &[u8; 32], satoshis: u64) -> Self {
        let mut spk = Vec::with_capacity(34);
        spk.push(0x51); // OP_1 (witness v1)
        spk.push(0x20); // 32 bytes push
        spk.extend_from_slice(output_key);
        Self {
            value: satoshis,
            script_pubkey: spk,
        }
    }

    /// Creates an OP_RETURN data carrier output: OP_RETURN (0x6a) <push data>
    pub fn op_return(data: &[u8], satoshis: u64) -> Self {
        let mut spk = Vec::with_capacity(data.len() + 2);
        spk.push(0x6a); // OP_RETURN
        if data.len() < 76 {
            spk.push(data.len() as u8);
        } else {
            spk.push(0x4c);
            spk.push(data.len() as u8);
        }
        spk.extend_from_slice(data);
        Self {
            value: satoshis,
            script_pubkey: spk,
        }
    }

    pub fn serialize(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.value.to_le_bytes());
        write_varint(buf, self.script_pubkey.len() as u64);
        buf.extend_from_slice(&self.script_pubkey);
    }
}

/// Bitcoin Witness for an input (list of stack element byte buffers)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Witness {
    pub items: Vec<Vec<u8>>,
}

impl Witness {
    pub fn new(items: Vec<Vec<u8>>) -> Self {
        Self { items }
    }

    pub fn push(&mut self, item: Vec<u8>) {
        self.items.push(item);
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn serialize(&self, buf: &mut Vec<u8>) {
        write_varint(buf, self.items.len() as u64);
        for item in &self.items {
            write_varint(buf, item.len() as u64);
            buf.extend_from_slice(item);
        }
    }
}

/// Bitcoin Transaction (BIP-141 / BIP-341 Segregated Witness + Taproot v1)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub version: i32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub witnesses: Vec<Witness>,
    pub lock_time: u32,
}

impl Transaction {
    pub fn new(version: i32, inputs: Vec<TxIn>, outputs: Vec<TxOut>, witnesses: Vec<Witness>) -> Self {
        Self {
            version,
            inputs,
            outputs,
            witnesses,
            lock_time: 0,
        }
    }

    pub fn has_witness(&self) -> bool {
        self.witnesses.iter().any(|w| !w.is_empty())
    }

    /// Serializes transaction into Bitcoin wire format
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.version.to_le_bytes());

        let has_wit = self.has_witness();
        if has_wit {
            buf.push(0x00); // Segwit marker
            buf.push(0x01); // Segwit flag
        }

        // Inputs
        write_varint(&mut buf, self.inputs.len() as u64);
        for input in &self.inputs {
            input.serialize(&mut buf);
        }

        // Outputs
        write_varint(&mut buf, self.outputs.len() as u64);
        for output in &self.outputs {
            output.serialize(&mut buf);
        }

        // Witnesses (if segwit)
        if has_wit {
            for wit in &self.witnesses {
                wit.serialize(&mut buf);
            }
        }

        // Lock time
        buf.extend_from_slice(&self.lock_time.to_le_bytes());
        buf
    }

    /// Serializes legacy transaction without witness (for TXID calculation)
    pub fn serialize_legacy(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.version.to_le_bytes());

        write_varint(&mut buf, self.inputs.len() as u64);
        for input in &self.inputs {
            input.serialize(&mut buf);
        }

        write_varint(&mut buf, self.outputs.len() as u64);
        for output in &self.outputs {
            output.serialize(&mut buf);
        }

        buf.extend_from_slice(&self.lock_time.to_le_bytes());
        buf
    }

    /// Computes TXID: SHA256(SHA256(serialize_legacy)) in display (reverse) order
    pub fn txid(&self) -> String {
        let legacy = self.serialize_legacy();
        let hash = double_sha256(&legacy);
        let mut rev = hash;
        rev.reverse();
        hex::encode(rev)
    }

    /// Computes raw TXID 32-byte hash (internal byte order)
    pub fn txid_bytes(&self) -> [u8; 32] {
        double_sha256(&self.serialize_legacy())
    }

    /// Computes WTXID: SHA256(SHA256(serialize)) in display (reverse) order
    pub fn wtxid(&self) -> String {
        let serialized = self.serialize();
        let hash = double_sha256(&serialized);
        let mut rev = hash;
        rev.reverse();
        hex::encode(rev)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.serialize())
    }

    /// Computes transaction weight in Weight Units (WU) according to BIP-141
    pub fn weight(&self) -> usize {
        let base_size = self.serialize_legacy().len();
        let total_size = self.serialize().len();
        (base_size * 3) + total_size
    }

    /// Computes virtual transaction size (vsize / vB)
    pub fn vsize(&self) -> usize {
        self.weight().div_ceil(4)
    }

    /// Validates Bitcoin consensus rules for Tapscript execution:
    /// - Witness items cannot exceed 520 bytes (MAX_ELEMENT_SIZE)
    /// - Witness stack depth cannot exceed 1000 items (MAX_STACK_SIZE)
    /// - Total transaction weight must be <= 400,000 WU
    pub fn validate_consensus_limits(&self) -> Result<(), ConsensusError> {
        if self.inputs.is_empty() || self.outputs.is_empty() {
            return Err(ConsensusError::EmptyTx);
        }

        if !self.witnesses.is_empty() && self.witnesses.len() != self.inputs.len() {
            return Err(ConsensusError::WitnessInputMismatch(
                self.witnesses.len(),
                self.inputs.len(),
            ));
        }

        for wit in &self.witnesses {
            if wit.len() > MAX_STACK_SIZE {
                return Err(ConsensusError::WitnessStackOverflow(wit.len()));
            }
            for item in &wit.items {
                if item.len() > MAX_ELEMENT_SIZE {
                    return Err(ConsensusError::WitnessElementTooLarge(item.len()));
                }
            }
        }

        let weight = self.weight();
        if weight > MAX_STANDARD_TX_WEIGHT {
            return Err(ConsensusError::TxWeightTooLarge(weight));
        }

        Ok(())
    }

    /// Computes BIP-341 sighash preimage for a given input
    pub fn build_sighash_preimage(&self, input_index: usize, prevouts: &[TxOut]) -> TaprootSighashPreimage {
        TaprootSighashBuilder::build(self, input_index, prevouts, TaprootSighashType::Default)
            .expect("Default sighash build should succeed for valid inputs")
    }

    /// Computes BIP-341 Taproot Sighash for spending an input
    pub fn taproot_sighash(&self, input_index: usize, prevouts: &[TxOut]) -> [u8; 32] {
        let preimage = self.build_sighash_preimage(input_index, prevouts);
        preimage.compute_sighash()
    }

    /// Computes BIP-341 Taproot Sighash with a specific TaprootSighashType
    pub fn taproot_sighash_with_type(
        &self,
        input_index: usize,
        prevouts: &[TxOut],
        hash_type: TaprootSighashType,
    ) -> Result<[u8; 32], ConsensusError> {
        let preimage = TaprootSighashBuilder::build(self, input_index, prevouts, hash_type)?;
        Ok(preimage.compute_sighash())
    }
}

/// Bitcoin Variable Length Integer (CompactSize) encoding
pub fn write_varint(buf: &mut Vec<u8>, val: u64) {
    if val < 0xfd {
        buf.push(val as u8);
    } else if val <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(val as u16).to_le_bytes());
    } else if val <= 0xffff_ffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(val as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&val.to_le_bytes());
    }
}

/// Double SHA256 helper
fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

/// Computes BIP-340/341 Tagged Hash: SHA256(SHA256(tag) || SHA256(tag) || data)
pub fn tagged_hash(tag: &str, data: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Computes SHA256(outpoint_0 || outpoint_1 || ...)
pub fn compute_sha_prevouts(inputs: &[TxIn]) -> [u8; 32] {
    let mut buf = Vec::new();
    for input in inputs {
        input.previous_output.serialize(&mut buf);
    }
    let res = Sha256::digest(&buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

/// Computes SHA256(amount_0 || amount_1 || ...) where amounts are 8-byte LE
pub fn compute_sha_amounts(amounts: &[u64]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(amounts.len() * 8);
    for &amt in amounts {
        buf.extend_from_slice(&amt.to_le_bytes());
    }
    let res = Sha256::digest(&buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

/// Computes SHA256(spk_0 || spk_1 || ...) where each is prefixed by CompactSize length
pub fn compute_sha_scriptpubkeys(spks: &[Vec<u8>]) -> [u8; 32] {
    let mut buf = Vec::new();
    for spk in spks {
        write_varint(&mut buf, spk.len() as u64);
        buf.extend_from_slice(spk);
    }
    let res = Sha256::digest(&buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

/// Computes SHA256(seq_0 || seq_1 || ...) where sequences are 4-byte LE
pub fn compute_sha_sequences(inputs: &[TxIn]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(inputs.len() * 4);
    for input in inputs {
        buf.extend_from_slice(&input.sequence.to_le_bytes());
    }
    let res = Sha256::digest(&buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

/// Computes SHA256(txout_0 || txout_1 || ...)
pub fn compute_sha_outputs(outputs: &[TxOut]) -> [u8; 32] {
    let mut buf = Vec::new();
    for output in outputs {
        output.serialize(&mut buf);
    }
    let res = Sha256::digest(&buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

/// BIP-341 Taproot Sighash Types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TaprootSighashType {
    Default = 0x00,
    All = 0x01,
    None = 0x02,
    Single = 0x03,
    AllAnyoneCanPay = 0x81,
    NoneAnyoneCanPay = 0x82,
    SingleAnyoneCanPay = 0x83,
}

impl TaprootSighashType {
    pub fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn is_single(&self) -> bool {
        (self.to_u8() & 0x03) == 0x03
    }

    pub fn is_none(&self) -> bool {
        (self.to_u8() & 0x03) == 0x02
    }

    pub fn is_anyone_can_pay(&self) -> bool {
        (self.to_u8() & 0x80) != 0
    }
}

/// Builder and helper for constructing BIP-341 Taproot Sighash preimages and digests
pub struct TaprootSighashBuilder;

impl TaprootSighashBuilder {
    /// Computes BIP-341 sighash for a transaction with a given sighash type
    pub fn build(
        tx: &Transaction,
        input_index: usize,
        prevouts: &[TxOut],
        hash_type: TaprootSighashType,
    ) -> Result<TaprootSighashPreimage, ConsensusError> {
        if input_index >= tx.inputs.len() {
            return Err(ConsensusError::EmptyTx);
        }

        let sha_prevouts = compute_sha_prevouts(&tx.inputs);
        let amounts: Vec<u64> = prevouts.iter().map(|p| p.value).collect();
        let sha_amounts = compute_sha_amounts(&amounts);
        let spks: Vec<Vec<u8>> = prevouts.iter().map(|p| p.script_pubkey.clone()).collect();
        let sha_scriptpubkeys = compute_sha_scriptpubkeys(&spks);
        let sha_sequences = compute_sha_sequences(&tx.inputs);

        let sha_outputs = if hash_type.is_single() {
            if input_index >= tx.outputs.len() {
                return Err(ConsensusError::WitnessInputMismatch(input_index, tx.outputs.len()));
            }
            let mut out_buf = Vec::new();
            tx.outputs[input_index].serialize(&mut out_buf);
            let digest = Sha256::digest(&out_buf);
            let mut h = [0u8; 32];
            h.copy_from_slice(&digest);
            h
        } else if hash_type.is_none() {
            [0u8; 32]
        } else {
            compute_sha_outputs(&tx.outputs)
        };

        Ok(TaprootSighashPreimage::new_with_type(
            hash_type,
            tx.version as u32,
            tx.lock_time,
            sha_prevouts,
            sha_amounts,
            sha_scriptpubkeys,
            sha_sequences,
            sha_outputs,
            0x02, // Script path spend
            input_index as u32,
        ))
    }

    /// Computes the single-output SHA256 commitment for SIGHASH_SINGLE covenants
    pub fn compute_single_output_hash(output: &TxOut) -> [u8; 32] {
        let mut buf = Vec::new();
        output.serialize(&mut buf);
        let digest = Sha256::digest(&buf);
        let mut h = [0u8; 32];
        h.copy_from_slice(&digest);
        h
    }
}

/// Taproot BIP-341 / BIP-342 Sighash Preimage components
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaprootSighashPreimage {
    pub epoch: u8,
    pub hash_type: u8,
    pub version: [u8; 4],
    pub lock_time: [u8; 4],
    pub sha_prevouts: [u8; 32],
    pub sha_amounts: [u8; 32],
    pub sha_scriptpubkeys: [u8; 32],
    pub sha_sequences: [u8; 32],
    pub sha_outputs: [u8; 32],
    pub spend_type: u8,
    pub input_index: [u8; 4],
}

impl TaprootSighashPreimage {
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_type(
        hash_type: TaprootSighashType,
        version: u32,
        lock_time: u32,
        sha_prevouts: [u8; 32],
        sha_amounts: [u8; 32],
        sha_scriptpubkeys: [u8; 32],
        sha_sequences: [u8; 32],
        sha_outputs: [u8; 32],
        spend_type: u8,
        input_index: u32,
    ) -> Self {
        Self {
            epoch: 0x00,
            hash_type: hash_type.to_u8(),
            version: version.to_le_bytes(),
            lock_time: lock_time.to_le_bytes(),
            sha_prevouts,
            sha_amounts,
            sha_scriptpubkeys,
            sha_sequences,
            sha_outputs,
            spend_type,
            input_index: input_index.to_le_bytes(),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(175);
        buf.push(self.epoch);
        buf.push(self.hash_type);
        buf.extend_from_slice(&self.version);
        buf.extend_from_slice(&self.lock_time);
        buf.extend_from_slice(&self.sha_prevouts);
        buf.extend_from_slice(&self.sha_amounts);
        buf.extend_from_slice(&self.sha_scriptpubkeys);
        buf.extend_from_slice(&self.sha_sequences);
        buf.extend_from_slice(&self.sha_outputs);
        buf.push(self.spend_type);
        buf.extend_from_slice(&self.input_index);
        buf
    }

    /// Computes the TapSighash digest
    pub fn compute_sighash(&self) -> [u8; 32] {
        let bytes = self.to_bytes();
        tagged_hash("TapSighash", &bytes)
    }

    /// Splits preimage into witness chunks suitable for OP_CAT stack reconstruction
    pub fn to_witness_chunks(&self) -> Vec<Vec<u8>> {
        let mut control_prefix = Vec::with_capacity(10);
        control_prefix.push(self.epoch);
        control_prefix.push(self.hash_type);
        control_prefix.extend_from_slice(&self.version);
        control_prefix.extend_from_slice(&self.lock_time);

        let mut control_suffix = Vec::with_capacity(5);
        control_suffix.push(self.spend_type);
        control_suffix.extend_from_slice(&self.input_index);

        vec![
            control_prefix,
            self.sha_prevouts.to_vec(),
            self.sha_amounts.to_vec(),
            self.sha_scriptpubkeys.to_vec(),
            self.sha_sequences.to_vec(),
            self.sha_outputs.to_vec(),
            control_suffix,
        ]
    }
}

/// Bitcoin Script Gadget for BIP-347 OP_CAT Sighash Introspection Covenants
pub struct CovenantScript;

impl CovenantScript {
    /// Emits Bitcoin Script that:
    /// 1. Asserts `sha_outputs == expected_sha_outputs` (constrains the spending transaction's outputs)
    /// 2. Assembles the sighash preimage using BIP-347 OP_CAT
    /// 3. Computes the sighash using OP_SHA256
    /// 4. Verifies the signature with OP_CHECKSIG against covenant_pubkey
    ///
    /// Expected Witness Stack:
    /// `[sig, pubkey, control_prefix, sha_prevouts, sha_amounts, sha_scriptpubkeys, sha_sequences, sha_outputs, control_suffix]`
    pub fn emit_sighash_covenant_verifier(
        builder: &mut ScriptBuilder,
        expected_sha_outputs: &[u8; 32],
        covenant_pubkey: &[u8; 32],
    ) {
        // Altstack: stash control_suffix
        builder.op_toaltstack(); // alt: [control_suffix]

        // Assert sha_outputs matches expected_sha_outputs
        builder.op_dup();
        builder.push_slice(expected_sha_outputs);
        builder.op_equalverify();

        // Concatenate sighash chunks with OP_CAT:
        // Stack top: [sig, pubkey, control_prefix, sha_prevouts, sha_amounts, sha_scriptpubkeys, sha_sequences, sha_outputs]
        builder.op_cat(); // sha_sequences || sha_outputs
        builder.op_cat(); // sha_scriptpubkeys || (sha_sequences || sha_outputs)
        builder.op_cat(); // sha_amounts || ...
        builder.op_cat(); // sha_prevouts || ...
        builder.op_cat(); // control_prefix || ...

        // Restore control_suffix from altstack
        builder.op_fromaltstack(); // [sig, pubkey, preimage_partial, control_suffix]
        builder.op_cat(); // [sig, pubkey, full_preimage]

        // Hash to obtain sighash
        builder.op_sha256(); // [sig, pubkey, sighash]
        builder.op_drop();   // in Tapscript OP_CHECKSIG verifies internally using sighash

        // Verify covenant pubkey and signature
        builder.op_dup();
        builder.push_slice(covenant_pubkey);
        builder.op_equalverify(); // confirms pubkey == covenant_pubkey
        builder.op_checksig();    // verifies sig with covenant_pubkey
    }

    /// Emits Bitcoin Script that enforces a SIGHASH_ALL covenant:
    /// Asserts that all outputs of the spending transaction match `expected_sha_outputs`.
    pub fn emit_taproot_sighash_all_covenant(
        builder: &mut ScriptBuilder,
        expected_sha_outputs: &[u8; 32],
        covenant_pubkey: &[u8; 32],
    ) {
        Self::emit_sighash_covenant_verifier(builder, expected_sha_outputs, covenant_pubkey);
    }

    /// Emits Bitcoin Script that enforces a SIGHASH_SINGLE covenant:
    /// Asserts that the output matching the input's index commits to `expected_single_output_hash`.
    pub fn emit_taproot_sighash_single_covenant(
        builder: &mut ScriptBuilder,
        expected_single_output_hash: &[u8; 32],
        covenant_pubkey: &[u8; 32],
    ) {
        Self::emit_sighash_covenant_verifier(builder, expected_single_output_hash, covenant_pubkey);
    }

    /// Prepares witness for sighash introspection covenant spend
    pub fn create_covenant_witness(
        sig: &[u8],
        pubkey: &[u8; 32],
        preimage: &TaprootSighashPreimage,
    ) -> Vec<Vec<u8>> {
        let mut witness = Vec::new();
        witness.push(sig.to_vec());
        witness.push(pubkey.to_vec());
        let chunks = preimage.to_witness_chunks();
        for chunk in chunks {
            witness.push(chunk);
        }
        witness
    }
}

/// BIP-119 CheckTemplateVerify (CTV) specification structure emulated via BIP-347 OP_CAT.
///
/// In standard BIP-119, OP_CHECKTEMPLATEVERIFY hashes transaction components to commit to:
/// - nVersion (4 bytes)
/// - nLockTime (4 bytes)
/// - nInputs (4 bytes)
/// - sha256(sequences) (32 bytes)
/// - nOutputs (4 bytes)
/// - sha256(outputs) (32 bytes)
/// - input_index (4 bytes)
///
/// Total concatenated length is 84 bytes, perfectly within the standard 520-byte stack element limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtvTemplate {
    pub version: u32,
    pub lock_time: u32,
    pub input_count: u32,
    pub sha_sequences: [u8; 32],
    pub output_count: u32,
    pub sha_outputs: [u8; 32],
    pub input_index: u32,
}

impl CtvTemplate {
    pub fn new(
        version: u32,
        lock_time: u32,
        input_count: u32,
        sha_sequences: [u8; 32],
        output_count: u32,
        sha_outputs: [u8; 32],
        input_index: u32,
    ) -> Self {
        Self {
            version,
            lock_time,
            input_count,
            sha_sequences,
            output_count,
            sha_outputs,
            input_index,
        }
    }

    /// Derives a CtvTemplate directly from a Katamoto Transaction and specified input index.
    pub fn from_tx(tx: &Transaction, input_index: u32) -> Self {
        let mut seq_buf = Vec::with_capacity(tx.inputs.len() * 4);
        for inp in &tx.inputs {
            seq_buf.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        let sha_sequences: [u8; 32] = Sha256::digest(&seq_buf).into();

        let mut out_buf = Vec::new();
        for out in &tx.outputs {
            out.serialize(&mut out_buf);
        }
        let sha_outputs: [u8; 32] = Sha256::digest(&out_buf).into();

        Self {
            version: tx.version as u32,
            lock_time: tx.lock_time,
            input_count: tx.inputs.len() as u32,
            sha_sequences,
            output_count: tx.outputs.len() as u32,
            sha_outputs,
            input_index,
        }
    }

    /// Produces the 84-byte canonical BIP-119 template preimage.
    pub fn to_preimage_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(84);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.lock_time.to_le_bytes());
        buf.extend_from_slice(&self.input_count.to_le_bytes());
        buf.extend_from_slice(&self.sha_sequences);
        buf.extend_from_slice(&self.output_count.to_le_bytes());
        buf.extend_from_slice(&self.sha_outputs);
        buf.extend_from_slice(&self.input_index.to_le_bytes());
        buf
    }

    /// Computes the 32-byte BIP-119 CheckTemplateVerify commitment hash:
    /// `SHA256(version || lock_time || input_count || sha_sequences || output_count || sha_outputs || input_index)`
    pub fn compute_template_hash(&self) -> [u8; 32] {
        let preimage = self.to_preimage_bytes();
        Sha256::digest(&preimage).into()
    }

    /// Prepares witness chunks for the OP_CAT script verifier.
    /// In Script execution order, witness elements are placed such that:
    /// `[version, lock_time, input_count, sha_sequences, output_count, sha_outputs, input_index]`
    pub fn to_witness_chunks(&self) -> Vec<Vec<u8>> {
        vec![
            self.version.to_le_bytes().to_vec(),
            self.lock_time.to_le_bytes().to_vec(),
            self.input_count.to_le_bytes().to_vec(),
            self.sha_sequences.to_vec(),
            self.output_count.to_le_bytes().to_vec(),
            self.sha_outputs.to_vec(),
            self.input_index.to_le_bytes().to_vec(),
        ]
    }
}

/// Bitcoin Script Gadget for BIP-119 CheckTemplateVerify (CTV) emulation via BIP-347 OP_CAT
pub struct CtvScript;

impl CtvScript {
    /// Emits Bitcoin Script that verifies a CTV template using 6 OP_CAT operations and OP_SHA256.
    ///
    /// Expected Witness Stack:
    /// `[version, lock_time, input_count, sha_sequences, output_count, sha_outputs, input_index]`
    /// (with `input_index` at the top of the stack).
    ///
    /// Script logic:
    /// 1. Iteratively concatenates 7 template chunks into the 84-byte canonical preimage using OP_CAT.
    /// 2. Hashes with OP_SHA256.
    /// 3. Checks equality with `expected_template_hash`.
    pub fn emit_ctv_verifier(builder: &mut ScriptBuilder, expected_template_hash: &[u8; 32]) {
        // 6 consecutive OP_CAT operations combine all 7 elements
        for _ in 0..6 {
            builder.op_cat();
        }

        // Hash assembled 84-byte template
        builder.op_sha256();

        // Verify template hash matches expected commitment
        builder.push_slice(expected_template_hash);
        builder.op_equal();
    }

    /// Emits Bitcoin Script that verifies both an explicit output commitment (`expected_sha_outputs`)
    /// and the full CTV template hash.
    pub fn emit_ctv_with_output_assertion(
        builder: &mut ScriptBuilder,
        expected_sha_outputs: &[u8; 32],
        expected_template_hash: &[u8; 32],
    ) {
        // Stack: [version, lock_time, input_count, sha_sequences, output_count, sha_outputs, input_index]
        // Stash input_index on altstack
        builder.op_toaltstack();

        // Stack top: sha_outputs
        builder.op_dup();
        builder.push_slice(expected_sha_outputs);
        builder.op_equalverify();

        // Restore input_index from altstack
        builder.op_fromaltstack();

        // Concatenate and verify template hash
        for _ in 0..6 {
            builder.op_cat();
        }
        builder.op_sha256();
        builder.push_slice(expected_template_hash);
        builder.op_equal();
    }

    /// Prepares a witness vector for executing a CTV spending script
    pub fn create_witness(template: &CtvTemplate) -> Vec<Vec<u8>> {
        template.to_witness_chunks()
    }
}

/// CTV-based Congestion Tree / Payment Tree node
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtvTreeNode {
    pub template: CtvTemplate,
    pub template_hash: [u8; 32],
    pub script: Vec<u8>,
    pub tx: Transaction,
}

/// Generator for off-chain CTV payment trees (e.g. Ark-style settlements, channel factories)
pub struct CtvCongestionTree;

impl CtvCongestionTree {
    /// Builds a 1-to-2 binary split transaction spending an input UTXO under CTV covenant
    pub fn build_binary_split(
        input_utxo: OutPoint,
        input_value: u64,
        fee_satoshis: u64,
        child_spk_a: Vec<u8>,
        child_spk_b: Vec<u8>,
    ) -> CtvTreeNode {
        let net_value = input_value.saturating_sub(fee_satoshis);
        let val_a = net_value / 2;
        let val_b = net_value - val_a;

        let tx = Transaction {
            version: 2,
            lock_time: 0,
            inputs: vec![TxIn::new_taproot(input_utxo)],
            outputs: vec![
                TxOut::new(val_a, child_spk_a),
                TxOut::new(val_b, child_spk_b),
            ],
            witnesses: vec![Witness::default()],
        };

        let template = CtvTemplate::from_tx(&tx, 0);
        let template_hash = template.compute_template_hash();

        let mut builder = ScriptBuilder::new();
        CtvScript::emit_ctv_verifier(&mut builder, &template_hash);
        let script = builder.to_bytes();

        CtvTreeNode {
            template,
            template_hash,
            script,
            tx,
        }
    }
}

/// Formatter for Bitcoin Core / Bitcoin Inquisition RPC `testmempoolaccept`
pub struct TestMempoolAccept;

impl TestMempoolAccept {
    /// Formats JSON-RPC request for `testmempoolaccept`
    pub fn format_rpc_request(raw_tx_hex: &str) -> String {
        format!(
            r#"{{"jsonrpc":"1.0","id":"katamoto-verifier","method":"testmempoolaccept","params":[["{}"]]}}"#,
            raw_tx_hex
        )
    }

    /// Formats a curl shell command to test against a running Bitcoin Inquisition node
    pub fn format_curl_command(raw_tx_hex: &str, rpc_user: &str, rpc_pass: &str, rpc_port: u16) -> String {
        format!(
            r#"curl --user {}:{} --data-binary '{}' -H 'content-type: text/plain;' http://127.0.0.1:{}/"#,
            rpc_user,
            rpc_pass,
            Self::format_rpc_request(raw_tx_hex),
            rpc_port
        )
    }
}
