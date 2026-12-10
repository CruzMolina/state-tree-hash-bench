# `state-tree-hash-bench`

Quantitative benchmarks and zero-dependency Lean 4 arithmetic proofs evaluating [Vitalik Buterin's Dec 10, 2026 proposal](https://x.com/VitalikButerin/status/2130830849767829834) to harden Ethereum's EL and CL state trees for 100-year ossification using `SHA3-384` (48-byte or 40-byte digests) instead of 32-byte `Keccak-256` / `SHA-256`.

![State-Tree Hash Benchmark](assets/state_tree_hash_bench.png)

## Headline Findings

1. **`SHA3-384` (`r = 104 B`, `c = 768`) hits a sharp 7-byte cliff on 48B 2-to-1 Merkle nodes, and `SHAKE256` at 48B output (`r = 136 B`, `c = 512`) dominates it for Merkle trees and STARKs.**
   - A 2-to-1 Merkle compression of two 48-byte children is `96 B`. Under FIPS-202 `pad10*1`, `SHA3-384` (`r = 104 B`) fits in 1 Keccak permutation iff domain/tweak overhead `d <= 7` bytes. At `d = 8` bytes (any 8-byte domain tag, tree-level tweak, or 31-byte EIP-7864 stem prefix), `SHA3-384` spills to **2 permutations (+100% STARK Keccak cost; `426.5 ns` vs `219.0 ns` = `1.95x` on Apple M2 Pro, and `433.7` vs `220.0 ns/node` = `1.97x` on a batched 16,384-node 1T layer)**.
   - By contrast, FIPS-202 `SHAKE256` at 48-byte output (`c = 512`, `r = 136 B`) has the **exact same collision resistance** as `SHA3-384`: `192b` classical collision, `128b` idealized query-only quantum BHT collision, `153.6b` memory-bounded quantum CNS collision, and `192b` memory-bounded CNS quantum preimage resistance (proved in [`StateTreeHash/SecurityBounds.lean`](StateTreeHash/SecurityBounds.lean)).
   - Keeping `r = 136 B` gives **39 bytes** of single-permutation headroom (`5.5x` more than `SHA3-384`), eliminates the `+30.8%` bulk hashing penalty (`606 MiB/s` vs `463 MiB/s` at 1 MiB, `1.31x`), and matches Ethereum's existing 136-byte `Keccak-256` sponge rate in STARK circuits.
   - *Exact FIPS 202 Table 4 preimage & capacity distinction:* Because a sponge of capacity `c` admits inner-state meet-in-the-middle preimage attacks in `2^(c/2)` classically and `2^(c/3)` under query-only quantum BHT (`2^(2c/5)` under CNS), `SHAKE256-384` (`c = 512`) gives `256b` classical preimage and `170.7b` query-only BHT preimage (vs. `384b` and `192b` for `SHA3-384`), plus `256b` / `170.7b` inner-state indifferentiability margin (vs. `384b` / `256b`). Even on idealized query-only BHT preimage, `SHAKE256-384` sits **42 bits above** the 128-bit quantum target.

2. **On the EVM and CL SSZ, 40-byte digests pay the full 48-byte 2-word/2-slot transition tax without clearing 128-bit BHT quantum collision security.**
   - Every digest strictly wider than 32 bytes spills into **2 EVM stack words**, **2 EVM storage slots**, and **2 CL SSZ 32-byte chunks** (unless SSZ bumps `BYTES_PER_CHUNK` to 48B or 64B), and overflows Solidity's `0x00..0x40` scratch space (`80 B` and `96 B` both exceed `64 B`).
   - Measured in pure EVM execution gas (`Solc 0.8.28` Cancun, `forge inspect MerkleBench gasEstimates` + `forge test`, storing standalone 40B/48B roots across two dedicated `bytes32` slots to avoid Solc's sub-word `SLOAD`-mask-`SSTORE` artifact), moving from `32B` to `40B` doubles cold `SSTORE` of a root (`22,492 -> 44,811` gas, **`+99.2%` / `1.99x`**), nearly doubles cold `SLOAD` (`2,471 -> 4,708` gas, **`+90.5%`**), and raises depth-32 Merkle verification from `6,304` to `8,443` gas (**`+33.9%`**). Moving from `40B` to `48B` has **identical 2-slot cost** (within `<0.3%` Solc selector/dispatch variance: `44,739` gas `storeRoot`, `8,465` gas depth-32 verify; plus `256 B` of extra proof calldata at depth 32), while upgrading quantum BHT collision security from `106.7b` to `128b` and CNS from `128b` to `153.6b`.

3. **On CPU silicon (e.g. non-STARK CL validators), `SHA-384` (ARMv8 `FEAT_SHA512` HW) beats `SHA3-384` by 2.1x to 4.2x.**
   - Standard `SHA-256` on a 64B 2-to-1 node already takes 2 blocks (`64 > 55`), whereas standard `SHA-384` on a 96B 2-to-1 node fits in **1 block** up to `d <= 15` bytes (`101.1 to 102.3 ns` on M2 Pro; `103.6 to 105.5 ns/node` batched 1T) and reaches `1,269 MiB/s` bulk throughput (`2.74x` faster than `SHA3-384`). The real design choice is CPU silicon speed (`SHA-384`) vs. STARK/EVM uniformity (`SHAKE256-384`).

4. **160-bit Ethereum addresses remain the weakest link by 75 to 112 bits.**
   - A 20-byte address has `80b` classical collision (`53b` BHT, `64b` CNS) and `80b` quantum preimage security: `112` classical bits (`75` BHT collision bits) below a 48-byte state tree. Hardening state trees to 48 bytes without addressing 20-byte `CREATE2`/address collisions leaves an asymmetric security boundary.

---

## 1. Security Bounds Summary (Proved in Lean 4, FIPS 202 Table 4)

Verified in [`StateTreeHash/SecurityBounds.lean`](StateTreeHash/SecurityBounds.lean) (`0 sorry`, `0` external deps, standard axioms only):

| Digest / Primitive | Output `n` | Cap `c` | Rate `r` | Classical Coll | Quantum BHT Coll | Quantum CNS Coll | Classical Preimage | BHT Preimage | CNS Preimage |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ETH Address` (20 B) | 160 b | 512 b | 136 B | **80 b** | **53 b** | **64 b** | 160 b | **80 b** | **80 b** |
| `Keccak-256 / SHA3-256` (32 B) | 256 b | 512 b | 136 B | 128 b | 85 b | 102 b | 256 b | 128 b | 128 b |
| `SHAKE256-320` (40 B) | 320 b | 512 b | **136 B** | 160 b | 106 b | **128 b** | 256 b | 160 b | 160 b |
| `SHA3-384` trunc 40 B | 320 b | 768 b | 104 B | 160 b | 106 b | **128 b** | 320 b | 160 b | 160 b |
| **`SHAKE256-384` (48 B)** | **384 b** | **512 b** | **136 B** | **192 b** | **128 b** | **153 b** | **256 b** | **170 b** | **192 b** |
| `SHA3-384` (48 B) | 384 b | 768 b | 104 B | 192 b | 128 b | 153 b | 384 b | 192 b | 192 b |

*(Exact floor integers proved in Lean 4; fractional values are `320/3 = 106.7`, `768/5 = 153.6`, `512/3 = 170.7`, `1024/5 = 204.8`.)*

---

## 2. Native Apple M2 Pro (`aarch64`) Benchmarks

Zero-dependency Rust implementation in [`bench/`](bench/) (`FEAT_SHA256=true`, `FEAT_SHA512=true`, 12 cores, p10 [2nd fastest] of 15 trials to filter OS preemption spikes, all NIST FIPS-202 & FIPS-180-4 KATs passing).

### 2A. 2-to-1 Merkle Node Compression vs. Domain/Tweak Overhead `d` (ns/op)

| Domain `d` (B) | Keccak-256 (64+d) | SHA-256 HW (64+d) | SHAKE256-320 (80+d) | SHA3-384t40 (80+d) | SHAKE256-384 (96+d) | SHA3-384 (96+d) | SHA-384 HW (96+d) | SHA3-384 / SHAKE256 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 217.1 | 46.0 | 214.6 | 216.3 | 215.7 (1p) | 217.3 (1p) | 101.1 (1b) | 1.01x |
| 1 | 215.4 | 44.9 | 218.3 | 215.5 | 216.8 (1p) | 217.5 (1p) | 101.9 (1b) | 1.00x |
| 7 | 212.0 | 45.7 | 216.5 | 213.9 | 213.9 (1p) | 212.7 (1p) | 102.3 (1b) | 0.99x |
| **8** | 215.5 | 45.6 | 218.5 | 212.7 | **219.0 (1p)** | **426.5 (2p)** | **101.8 (1b)** | **1.95x** |
| 15 | 216.0 | 45.1 | 213.5 | 214.9 | 211.8 (1p) | 425.2 (2p) | 101.8 (1b) | 2.01x |
| 16 | 215.2 | 45.6 | 214.7 | 213.9 | 220.6 (1p) | 419.7 (2p) | 193.4 (2b) | 1.90x |
| 23 | 217.6 | 45.9 | 219.9 | 215.3 | 219.0 (1p) | 430.2 (2p) | 210.4 (2b) | 1.96x |
| 24 | 223.2 | 46.0 | 220.6 | 431.2 | 226.6 (1p) | 432.2 (2p) | 197.3 (2b) | 1.91x |
| 31 | 217.6 | 45.5 | 216.9 | 428.6 | 217.9 (1p) | 430.1 (2p) | 199.6 (2b) | 1.97x |
| 39 | 218.0 | 47.5 | 218.6 | 431.1 | 217.9 (1p) | 432.0 (2p) | 199.6 (2b) | 1.98x |
| 40 | 212.7 | 44.6 | 219.0 | 426.1 | 427.4 (2p) | 420.8 (2p) | 196.3 (2b) | 0.98x |

### 2B. Bulk Hashing Throughput (MiB/s, p10 of 15)

| Size | Keccak-256 | SHAKE256-384 (r=136) | SHA3-384 (r=104) | SHA3-384 / SHAKE256 | SHA-256 HW | SHA-384 HW |
|---:|---:|---:|---:|---:|---:|---:|
| 1 KiB | 576 MiB/s | 579 MiB/s | 455 MiB/s | 1.27x | 2,124 MiB/s | 1,151 MiB/s |
| 64 KiB | 625 MiB/s | 619 MiB/s | 469 MiB/s | 1.32x | 2,270 MiB/s | 1,301 MiB/s |
| 1 MiB | 608 MiB/s | **606 MiB/s** | **463 MiB/s** | **1.31x** | 2,233 MiB/s | **1,269 MiB/s** |

### 2C. Batched 16,384-Node Merkle Layer Rebuild (ns/node, p10 of 15)

| Construction | Input (B) | 1T (ns/node) | 12T (ns/node) |
|---|---:|---:|---:|
| `Keccak-256` (32B, `d = 0`) | 64 | 214.5 | 43.1 |
| `SHA-256 HW` (32B, `d = 0`) | 64 | 44.2 | 13.4 |
| `SHAKE256-320` (40B, `d = 0`) | 80 | 218.3 | 34.2 |
| `SHAKE256-384` (48B, `d = 0`) | 96 | 218.3 | 34.9 |
| `SHA3-384` (48B, `d = 0`) | 96 | 216.6 | 35.9 |
| `SHA-384 HW` (48B, `d = 0`) | 96 | **103.6** | **20.9** |
| `SHAKE256-384` (48B, `d = 8` domain tag) | 104 | **220.0** | **34.9** |
| `SHA3-384` (48B, `d = 8` domain tag, cliff) | 104 | **433.7** | **61.0** |
| `SHA-384 HW` (48B, `d = 8` domain tag) | 104 | **105.5** | **20.7** |

---

## 3. Foundry EVM Gas & Witness Bandwidth (32B vs 40B vs 48B)

Zero-dependency Foundry suite in [`evm/`](evm/) (`Solc 0.8.28`, optimizer 200 runs, Cancun, `9/9` passing). All gas figures below are **pure EVM execution gas** (excluding the 21,000 base transaction fee) from `forge inspect MerkleBench gasEstimates` and `forge test -vvvv`.

| Operation | 32B (1 word/slot) | 40B (2 words/slots) | 48B (2 words/slots) | 40B vs 32B | 48B vs 40B |
|---|---:|---:|---:|---:|---:|
| `storeRoot` (cold `SSTORE`, exec)* | 22,492 gas | **44,811 gas** | **44,739 gas** | **+99.2% (1.99x)** | **identical (<0.2%)** |
| `loadRoot` (cold `SLOAD`, exec) | 2,471 gas | **4,708 gas** | **4,618 gas** | **+90.5% (1.91x)** | **identical (<2%)** |
| `verifyMerkle` (depth 32, exec)** | 6,304 gas | **8,443 gas** | **8,465 gas** | **+33.9% (+2,139)** | **identical (+0.26%)** |
| Depth-32 proof bytes | 1,024 B | 1,280 B | 1,536 B | +25.0% | +20.0% (+256 B) |
| EIP-7623 calldata floor (all non-zero, 40 gas/B) | 40,960 gas | 51,200 gas | 61,440 gas | +10,240 gas | +10,240 gas |
| CL SSZ chunks per `Root` (`BYTES_PER_CHUNK=32`) | 1 chunk | **2 chunks** | **2 chunks** | 2.00x | 1.00x |

*\*`storeRoot40` / `storeRoot48` store the tail in a dedicated full `bytes32` slot to avoid Solc's sub-word `SLOAD`-mask-`SSTORE` penalty (`+2,100` extra cold `SLOAD` gas if declared as `bytes8`/`bytes16` struct fields). The 72-gas difference between `44,811` and `44,739` is Solc function-selector dispatch / ABI mask ordering, not an intrinsic storage cost difference. Including the 21,000 tx base + calldata fee, `forge test --gas-report` reports `44,208 / 66,751 / 66,775` gas.*

*\*\*`verifyMerkle40` / `verifyMerkle48` uses native `keccak256` (`48` gas for 80B/96B vs `42` gas for 64B) plus 6 gas/level (`192` gas total) of `shl + and` to simulate a 2-word hash return, leaving `~1,947` to `1,969` gas (`+31%`) of pure 2-word EVM stack, memory-expansion, calldata-copy, and word-hash overhead.*

---

## Reproduce

```bash
# 1. Lean 4 proofs (0 sorry, 0 external deps)
lake build --wfail

# 2. Native ARMv8 Rust KATs + benchmarks
cd bench
cargo test --target aarch64-apple-darwin
cargo run --release --target aarch64-apple-darwin

# 3. Foundry EVM gas benchmarks
cd ../evm
forge inspect MerkleBench gasEstimates
forge test --gas-report -vv
```

## License

Dual-licensed under MIT or Apache-2.0.
