# Katamoto

**Zero-Knowledge STARK Verifier & Tapscript Compiler for Bitcoin**

[![Build & Test](https://img.shields.io/badge/tests-164%2F164%20passing-brightgreen?style=flat-square)](https://github.com/AlphaSparrow/katamoto)
[![Rust](https://img.shields.io/badge/rust-2021-blue?style=flat-square)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![BIP-347](https://img.shields.io/badge/BIP--347-OP__CAT-success?style=flat-square)](https://github.com/bitcoin/bips/pull/1628)
[![Sponsor](https://img.shields.io/badge/sponsor-GitHub%20Sponsors-ff69b4?style=flat-square&logo=github)](https://github.com/sponsors/AlphaSparrow)
[![Version](https://img.shields.io/badge/version-v0.2.0-orange?style=flat-square)](https://github.com/AlphaSparrow/katamoto/releases/tag/v0.2.0)

Katamoto is a cryptographic execution engine and Tapscript compiler that compiles Circle STARK (Stwo) zero-knowledge proof verification down to native Bitcoin Script. It supports both **BIP-347 (`OP_CAT`) covenants** on testbeds like Bitcoin Inquisition/Signet and **1-round optimistic dispute state machines (BitVM2 / BitVM3)** on Bitcoin mainnet today.

---

## Key Architectural Primitives

* **Circle STARKs over Mersenne-31**: Operates over the twin Circle curve $\mathcal{C}(M_{31}): x^2 + y^2 = 1$ of order $2^{31}$, enabling native power-of-2 FFTs without complex pairing-friendly elliptic curves.
* **Consensus-Strict Arithmetic**: Strictly satisfies BIP-342's 4-byte signed `ScriptNum` limit ($[-2^{31}+1, 2^{31}-1]$) using an overflow-free subtraction sequence ($a - (p - b)$) for all $M_{31}$ operations.
* **Quaternary (4-ary) & Preimage-Bound Merkle Trees**: Supports both binary and 4-ary Merkle trees using `OP_CAT` and `OP_SHA256`. 4-ary Merkle trees halve authentication depth ($\log_4 N = \frac{1}{2}\log_2 N$), slashing on-chain hashing calls by 50%.
* **High-Arity Circle FRI Folding**: Supports 4-to-1, 8-to-1, and 16-to-1 skip-layer folding, eliminating up to 75% of intermediate Merkle commitments and fitting well within standard 520-byte leaf limits.
* **Vectorized Hint Packing Gadgets**: Verifies batches of 16-bit range checks and LogUp lookup arguments via `OP_CAT` hint serialization and `OP_SIZE` (0x82) boundary enforcement.
* **BIP-119 CheckTemplateVerify (CTV) Emulation**: Implements canonical CTV covenants and multi-hop congestion trees via `OP_CAT` and SHA-256 committing to version, locktime, sequences, and outputs within 84 bytes.
* **BitVM3 1-Round Cut-and-Choose**: Partitioned state checkpointing eliminating multi-round interactive bisection entirely for instantaneous on-chain dispute slashing.
* **Multi-Column LogUp Memory & Registers**: Enforces read-after-write sorted memory consistency and register permutation arguments via fractional derivative sums over $QM_{31}$.
* **Poseidon2 over Mersenne-31**: Algebraic hash permutation with $x^5$ S-box and MDS linear diffusion for native zero-knowledge circuits in Script.
* **BIP-341 Covenant Introspection**: Native `SIGHASH_ALL` and `SIGHASH_SINGLE` covenant introspection builders verifying spending outputs directly on stack.
* **2-Level Dispute Bisection State Machine**:
  * **Level 1**: Pinpoints a disputed execution statement out of $N$ aggregated claims via Merkle path isolation.
  * **Level 2**: Executes targeted state transition fraud, statement tamper, or algebraic FRI colinearity slashing ($lhs \ne t1 + t2$).
* **ZeroSync Header Chain Light Client**: Verifies Bitcoin block headers, Median-Time-Past (MTP) consensus rules, and difficulty target retargeting in Tapscript.
* **PactVault Post-Quantum Covenants**: Post-quantum recovery vaults combining classical Schnorr signatures with Winternitz OTS (WOTS) and CSV relative timelocks, plus pure **BIP-360 Pay-to-Merkle-Root (P2MR)** compilation (`OP_2 <32B root>`) and canonical `BIP341_NUMS_POINT` key-path burning.
* **BIP-361 Quantum Escape Hatch**: Zero-knowledge seed-lifting circuit (`QuantumEscapeCompiler`) enabling frozen legacy UTXOs to migrate to quantum-safe BIP-360 P2MR addresses via `OP_CAT` + `OP_SHA256`, Circle FRI traces, and W-OTS destination binding without exposing ECDSA/Schnorr public keys on-chain.
* **Grover-Aware 128-Bit PQ Soundness**: Enforces post-quantum security margins (`PQ_128_ARITY4`, `PQ_128_ARITY8`) accounting for Grover's quadratic speedup on PoW grinding (`pow_bits / 2`) and SHA-256 preimage bounds.

---

## Workspace Architecture

```
katamoto/
├── crates/
│   ├── katamoto-script/    # Tapscript VM, BIP-347 OP_CAT, OP_SIZE, optimizer, covenants, WOTS
│   ├── katamoto-field/     # M31 & QM31 arithmetic, Circle group algebra, Montgomery batch inversion
│   ├── katamoto-fri/       # Preimage-bound Merkle trees, 4-ary trees, 4:1..16:1 folding, tradeoffs
│   ├── katamoto-air/       # Fibonacci AIR, LogUp lookups, vectorized range checks, TapTree compiler
│   ├── katamoto-stwo/      # Stwo proof parser, 2-level dispute bisection, ZeroSync light client
│   └── katamoto-cli/       # CLI telemetry suite, Pareto frontier trade-offs, transaction emitter
└── docs/
    ├── STARK_VERIFICATION_TRADEOFFS.md   # Settlement cost models, list-decoding bounds & fee elasticity
    └── OP_CAT_AND_OP_MUL_FRONTIER.md    # In-depth research: multiplication bottlenecks, OP_CAT vs OP_MUL
```

| Crate | Purpose | Key Modules & Primitives |
| :--- | :--- | :--- |
| [`katamoto-script`](./crates/katamoto-script) | Tapscript VM & Assembler | Strict 4-byte ScriptNum VM, `OP_CAT` (0x7e), `OP_SIZE` (0x82), peephole optimizer, `SIGHASH_ALL`/`SINGLE` covenants, WOTS, `PactVault` |
| [`katamoto-field`](./crates/katamoto-field) | Field & Curve Primitives | $M_{31}$, $QM_{31}$, subtraction-trick addition, Montgomery batch inversion, Circle group arithmetic |
| [`katamoto-fri`](./crates/katamoto-fri) | FRI & Merkle Tree Gadgets | Preimage-bound Merkle verifiers, Quaternary (4-ary) Merkle trees, 4:1 to 16:1 skip-layer folding, `FriTradeoffMatrix` |
| [`katamoto-air`](./crates/katamoto-air) | AIR Constraints & Compilers | Fibonacci AIR, LogUp lookups, `VectorizedRangeCheck16Gadget`, TapTree partitioning compiler, BitVM dispute graphs |
| [`katamoto-stwo`](./crates/katamoto-stwo) | Stwo Bridge & zkVM Verifier | Stwo proof parser, canonical recursive verifier, `TwoLevelBisectionDispute`, ZeroSync light client MTP engine |
| [`katamoto-cli`](./crates/katamoto-cli) | Benchmarks & Settlement CLI | Telemetry suite (`bench --json`), `tradeoffs`, descriptor export, transaction emitter, RPC tester |

---

## Technical Details

### 1. Consensus-Safe $M_{31}$ Arithmetic
In BIP-342 Tapscript, numeric operands for arithmetic opcodes are strictly capped at 4 bytes signed ($[-2^{31}+1, 2^{31}-1]$). Direct addition $a + b$ over $M_{31} = 2^{31} - 1$ can yield $2^{32} - 4$, which requires a 5th sign byte and triggers an immediate consensus error. Katamoto resolves this using an overflow-free subtraction trick:

$$b' = p - b \in [1, p]$$
$$\text{res} = a - b' = a + b - p \in [-p, p-2]$$
$$\text{if } \text{res} < 0: \quad \text{res} \leftarrow \text{res} + p$$

Every intermediate operand is guaranteed to stay strictly within $[-2147483647, 2147483647]$, complying with Bitcoin consensus without limb splitting.

### 2. Empirical Settlement Costs & TapTree Partitioning

Because standard Taproot transactions reveal only a single executing leaf script, verification costs are distributed across partitioned TapTree leaves. All leaves strictly conform to the 520-byte script size limit:

| Spend Target | Script Size | Witness Size | Virtual Size (vB) | Weight Units (WU) | % of Block Budget |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Leaf 0: Boundary Check | 7 B | 139 B | 131 vB | 522 WU | 0.13% |
| Leaf 1: OOD Quotient | 25 B | 147 B | 136 vB | 542 WU | 0.14% |
| Leaf 2: Trace Merkle Auth | 38 B | 158 B | 143 vB | 570 WU | 0.14% |
| Leaves 3–6: Circle FRI Queries (4 rounds) | 162 B (ea.) | ~620 B (ea.) | ~254 vB (ea.) | ~1,014 WU (ea.) | 0.25% (ea.) |
| **Complete Settlement (7 Spends)** | **—** | **—** | **~1,426 vB** | **~5,690 WU** | **~1.42%** |

*(Standard maximum transaction weight is 400,000 WU; the entire proof verification suite consumes less than 1.5% of a standard transaction weight limit).*

### 3. High-Arity Folding & Quaternary Merkle Trees

Standard binary FRI folding commits to every intermediate degree reduction layer ($D \to D/2$). For a $2^{16}$ trace, this requires 16 Merkle path checks per query. Katamoto employs two breakthrough compression mechanisms:
1. **Quaternary (4-ary) Merkle Trees**: Hashes 4 children $P = \text{SHA256}(c_0 \,\|\, c_1 \,\|\, c_2 \,\|\, c_3)$ in a single 128-byte chunk. This halves tree depth from 16 to 8, eliminating 50% of on-chain `OP_SHA256` hashing operations.
2. **High-Arity Skip-Folding (4-to-1, 8-to-1, 16-to-1)**: Folds 2, 3, or 4 algebraic layers directly within Tapscript before authenticating against the next committed root. 16-to-1 folding reduces total settlement weight by 68.4%.

---

## The Research Frontier: `OP_CAT` and `OP_MUL`

Katamoto actively investigates the cryptographic boundary between **BIP-347 (`OP_CAT`)** and proposed arithmetic extensions like **`OP_MUL`**.

### The Current Multiplication Bottleneck
In Bitcoin Script today, `OP_MUL` is disabled (CVE-2010-5137). Performing field multiplication in script requires:
* **Double-and-Add**: ~868 opcodes per 31-bit multiplication. For a quartic extension element in $QM_{31}$ (16 base multiplications), this demands **~13,888 opcodes**, exceeding single-leaf Tapscript execution budgets.
* **Witness-Supplied Colinearity Gadgets**: Katamoto bypasses this by providing $(lhs, t1, t2)$ in the witness and asserting $lhs == t1 + t2$ in $O(1)$ additions, while deferring malicious product detection to the 2-level dispute bisection game.

### How `OP_CAT` Emulates Multiplication
With `OP_CAT`, multiplication can be achieved without arithmetic opcodes through:
* **Nibble Lookup Tables**: Extracting precomputed 4-bit $\times$ 4-bit products from a 128-byte static table using dynamic string slicing.
* **Mersenne Circular Shifts**: In $M_{31} = 2^{31} - 1$, multiplying by $2^k \pmod p$ is an exact 31-bit circular bit rotation. `OP_CAT` string concatenation and splitting allows evaluating powers-of-two without shift opcodes.

### The Impact of an `OP_MUL` Soft-Fork
Restoring `OP_MUL` (with 32-bit or 64-bit wide output $[L, H]$) radically transforms Bitcoin ZK verification:
* **Mersenne Reduction Identity**: Because $2^{31} \equiv 1 \pmod{2^{31}-1}$, any 62-bit product $P = 2^{31}H + L$ reduces via a single addition:
  $$P \equiv H + L \pmod{2^{31}-1}$$
* **Instantaneous 1-Tx Verification**: A full $QM_{31}$ multiplication drops from **13,888 opcodes to ~64 opcodes**. The entire Circle STARK verifier compresses from multi-transaction dispute trees into a **single 250-byte Taproot leaf spend**.
* **Minimalist Consensus Philosophy**: Instead of enshrining a 50,000-line C++ verifier via `OP_STARK_VERIFY`, activating two general-purpose opcodes—`OP_CAT` + `OP_MUL` (<50 lines of consensus code)—unlocks general-purpose STARKs, SNARKs, and post-quantum cryptography on Bitcoin L1.

*For complete mathematical derivations, benchmark matrices, and consensus analysis, see [`docs/OP_CAT_AND_OP_MUL_FRONTIER.md`](./docs/OP_CAT_AND_OP_MUL_FRONTIER.md).*

---

## Quickstart

```bash
# Clone repository
git clone https://github.com/AlphaSparrow/katamoto.git
cd katamoto

# Run complete workspace test suite (164 tests across 6 crates)
cargo test --workspace

# Compile pure Post-Quantum BIP-360 P2MR vault & Grover PQ preset
cargo run -p katamoto-cli -- bip360-p2mr

# Execute BIP-361 Quantum Escape Hatch seed-lifting migration in Tapscript VM
cargo run -p katamoto-cli -- quantum-escape

# Run benchmarks and folding telemetry
cargo run -p katamoto-cli -- bench

# Grind Fiat-Shamir PoW nonce and verify in Bitcoin Script VM
cargo run -p katamoto-cli -- pow-grind 12

# Build Poseidon2-over-M31 algebraic Merkle tree and verify in VM
cargo run -p katamoto-cli -- poseidon2-merkle 4

# Audit Stwo proof structural integrity & compile batched FRI TapTree
cargo run -p katamoto-cli -- stwo-audit

# Explore multi-dimensional L1 settlement trade-offs and Pareto frontier
cargo run -p katamoto-cli -- tradeoffs 96 4 16

# Derive formal FRI soundness bounds (Unique vs Johnson vs Conjectured)
cargo run -p katamoto-cli -- soundness 1 4 0

# Simulate BitVM3 1-round cut-and-choose slashing on Tapscript VM
cargo run -p katamoto-cli -- bitvm3 4 100000000

# Demonstrate BIP-119 CTV emulation & congestion payment tree
cargo run -p katamoto-cli -- ctv-covenant

# Emit raw Taproot spend transaction and testmempoolaccept JSON payload
cargo run -p katamoto-cli -- emit-tx 0

# Demonstrate Post-Quantum Recoverable Vault under simulated quantum key compromise
cargo run -p katamoto-cli -- pq-vault 50000000 144
```

### Testing on Bitcoin Inquisition (Regtest)
To validate transactions against a local node with BIP-347 enabled:
```bash
# 1. Start Bitcoin Inquisition node with OP_CAT enabled
bitcoind -regtest -txindex -fallbackfee=0.0001 -bip347=1

# 2. Emit transaction and test acceptance via testmempoolaccept
RPC_PAYLOAD=$(cargo run -q -p katamoto-cli -- emit-tx 0 | grep -A1 "Bitcoin Inquisition" | tail -n1)
curl --user rpcuser:rpcpass --data-binary "$RPC_PAYLOAD" -H 'content-type: text/plain;' http://127.0.0.1:18443/
```

---

## Research Papers & Documentation

* **[`docs/STARK_VERIFICATION_TRADEOFFS.md`](./docs/STARK_VERIFICATION_TRADEOFFS.md)**: Proof-of-work grinding vs query count trade-offs, list-decoding proximity gaps, and L1 fee elasticity models.
* **[`docs/OP_CAT_AND_OP_MUL_FRONTIER.md`](./docs/OP_CAT_AND_OP_MUL_FRONTIER.md)**: Research treatise on `OP_CAT` lookup multiplication, `OP_MUL` Mersenne reduction, and single-leaf STARK verification.

---

## Sponsoring Katamoto

If you find Katamoto valuable for your research on Bitcoin covenants, STARK verifiers, and zero-knowledge scaling on Bitcoin, consider supporting ongoing independent development:

* **GitHub Sponsors**: [github.com/sponsors/AlphaSparrow](https://github.com/sponsors/AlphaSparrow)

---

## License

Licensed under the [MIT License](LICENSE).
