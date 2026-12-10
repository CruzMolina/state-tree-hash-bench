# `state-tree-hash-bench`

Quantitative benchmarks and zero-dependency Lean 4 arithmetic proofs evaluating [Vitalik Buterin's Dec 10, 2026 proposal](https://x.com/VitalikButerin/status/2130830849767829834) to harden Ethereum's EL and CL state trees for 100-year ossification using `SHA3-384` (48-byte or 40-byte digests) instead of 32-byte `Keccak-256` / `SHA-256`.

![State-Tree Hash Benchmark](assets/state_tree_hash_bench.png)

## Headline Findings

1. **`SHA3-384` (`r = 104 B`, `c = 768`) hits a sharp 7-byte cliff on 48B 2-to-1 Merkle nodes, and `SHAKE256` at 48B output (`r = 136 B`, `c = 512`) strictly dominates it for Merkle trees and STARKs.**
   - A 2-to-1 Merkle compression of two 48-byte children is `96 B`. Under FIPS-202 `pad10*1`, `SHA3-384` (`r = 104 B`) fits in 1 Keccak permutation iff domain/tweak overhead `d <= 7` bytes. At `d = 8` bytes (any 8-byte domain tag, tree-level tweak, or 31-byte EIP-7864 stem prefix), `SHA3-384` spills to **2 permutations (+95% to +98% latency, `223.4 ns -> 441.0 ns` on Apple M2 Pro, +100% STARK Keccak cost)**.
   - By contrast, FIPS-202 `SHAKE256` truncated to 48 bytes (`c = 512`, `r = 136 B`) has the **exact same** classical collision (`192b`), idealized query-only quantum BHT (`128b`), memory-bounded quantum CNS (`153b`), and quantum Grover preimage (`192b`) security bounds as `SHA3-384` (proved in [`StateTreeHash/SecurityBounds.lean`](StateTreeHash/SecurityBounds.lean)), because `c = 512 >= n = 384` means output width is the binding constraint in all four metrics.
   - Keeping `r = 136 B` gives **39 bytes** of single-permutation headroom (`5.5x` more than `SHA3-384`), eliminates the `+30.8%` bulk hashing penalty (`590 MiB/s` vs `452 MiB/s` at 1 MiB, matching the proved `17 / 13` ratio), and matches Ethereum's existing 136-byte `Keccak-256` sponge rate in STARK circuits.
   - *Honest capacity caveat:* `SHA3-384`'s extra 256 bits of capacity (`c = 768` vs `512`) buys higher inner-state sponge indifferentiability margin (`384b` vs `256b` classical; `256b` vs `170b` BHT; `307b` vs `204b` CNS), even though `c = 512` already strictly exceeds every 48-byte output bound (`192b` / `128b` / `153b`).

2. **On the EVM and CL SSZ, 40-byte digests pay almost the entire 48-byte transition tax without clearing 128-bit BHT quantum security.**
   - Every digest strictly wider than 32 bytes spills into **2 EVM stack words**, **2 EVM storage slots**, and **2 CL SSZ 32-byte chunks** (unless SSZ bumps `BYTES_PER_CHUNK` to 48B or 64B), and overflows Solidity's `0x00..0x40` scratch space (`80 B` and `96 B` both exceed `64 B`).
   - In Foundry (`Solc 0.8.28`, Cancun), moving from `32B` to `40B` jumps cold `SSTORE` of a root from `44,208` to `66,796` gas (`+51.1%`), cold `SLOAD` from `2,471` to `4,726` gas (`+91.3%`), and depth-32 assembly Merkle verification from `6,304` to `8,443` gas (`+33.9%`). Moving from `40B` to `48B` adds only **`+12` gas (`+0.02%`)** on `storeRoot` and **`+22` gas (`+0.26%`)** on depth-32 verification (plus `256 B` of extra proof calldata at depth 32: `1,536 B` vs `1,280 B`), while upgrading quantum BHT security from `106b` to `128b` and CNS from `128b` to `153b`.

3. **On CPU silicon (e.g. non-STARK CL validators), `SHA-384` (ARMv8 `FEAT_SHA512` HW) beats `SHA3-384` by 2.1x to 4.0x.**
   - Standard `SHA-256` on a 64B 2-to-1 node already takes 2 blocks (`64 > 55`), whereas standard `SHA-384` on a 96B 2-to-1 node fits in **1 block** up to `d <= 15` bytes (`104.2 to 108.8 ns` on M2 Pro vs `221.9 to 441.0 ns` for `SHA3-384`), and reaches `1,200 MiB/s` bulk throughput (`2.65x` faster than `SHA3-384`). The real tradeoff is CPU speed (`SHA-384`) vs. STARK/EVM uniformity (`SHAKE256-384`).

4. **160-bit Ethereum addresses remain the weakest link by 75 to 112 bits.**
   - A 20-byte address has `80b` classical collision (`53b` BHT, `64b` CNS) and `80b` Grover preimage security: `112` classical bits (`75` BHT bits) below a 48-byte state tree. Hardening state trees to 48 bytes without addressing 20-byte `CREATE2`/address collisions leaves an asymmetric security boundary.

---

## 1. Security Bounds Summary (Proved in Lean 4)

Verified in [`StateTreeHash/SecurityBounds.lean`](StateTreeHash/SecurityBounds.lean) (`0 sorry`, `0` external deps, standard axioms only):

| Digest / Primitive | Output `n` | Capacity `c` | Rate `r` | Classical Coll (`min(n/2,c/2)`) | Quantum BHT (`min(n/3,c/3)`) | Quantum CNS (`min(2n/5,2c/5)`) | Grover Preimage | Inner-Cap BHT (`c/3`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `ETH Address` (20 B) | 160 b | 512 b | 136 B | **80 b** | **53 b** | **64 b** | **80 b** | 170 b |
| `Keccak-256 / SHA3-256` (32 B) | 256 b | 512 b | 136 B | 128 b | 85 b | 102 b | 128 b | 170 b |
| `SHAKE256-320` (40 B) | 320 b | 512 b | **136 B** | 160 b | 106 b | **128 b** | 160 b | 170 b |
| `SHA3-384` trunc 40 B | 320 b | 768 b | 104 B | 160 b | 106 b | **128 b** | 160 b | 256 b |
| **`SHAKE256-384` (48 B)** | **384 b** | **512 b** | **136 B** | **192 b** | **128 b** | **153 b** | **192 b** | **170 b** |
| `SHA3-384` (48 B) | 384 b | 768 b | 104 B | 192 b | 128 b | 153 b | 192 b | 256 b |

*(Exact floor integers are proved in Lean 4; fractional exact values are `320/3 = 106.7`, `768/5 = 153.6`, `512/3 = 170.7`, `1024/5 = 204.8`.)*

---

## 2. Native Apple M2 Pro (`aarch64`) Benchmarks

Zero-dependency Rust implementation in [`bench/`](bench/) (`FEAT_SHA256=true`, `FEAT_SHA512=true`, 12 cores, median of 9 trials, all NIST FIPS-202 & FIPS-180-4 KATs passing).

### 2A. 2-to-1 Merkle Node Compression vs. Domain/Tweak Overhead `d` (ns/op)

| Domain `d` (B) | Keccak-256 (64+d) | SHA-256 HW (64+d) | SHAKE256-320 (80+d) | SHA3-384t40 (80+d) | SHAKE256-384 (96+d) | SHA3-384 (96+d) | SHA-384 HW (96+d) | SHA3-384 / SHAKE256 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 222.3 | 47.4 | 222.8 | 267.0 | 225.8 (1p) | 221.9 (1p) | 104.2 (1b) | 0.98x |
| 1 | 225.6 | 47.2 | 224.9 | 223.3 | 224.7 (1p) | 221.6 (1p) | 108.3 (1b) | 0.99x |
| 7 | 225.6 | 48.6 | 223.6 | 222.1 | 225.3 (1p) | 223.4 (1p) | 106.4 (1b) | 0.99x |
| **8** | 225.0 | 46.6 | 225.6 | 224.0 | **225.7 (1p)** | **441.0 (2p)** | **108.8 (1b)** | **1.95x** |
| 15 | 224.8 | 47.9 | 223.4 | 223.1 | 221.6 (1p) | 439.2 (2p) | 106.3 (1b) | 1.98x |
| 16 | 223.6 | 46.1 | 222.8 | 222.3 | 224.0 (1p) | 438.8 (2p) | 203.7 (2b) | 1.96x |
| 23 | 225.9 | 47.6 | 224.6 | 222.4 | 225.3 (1p) | 438.2 (2p) | 201.4 (2b) | 1.95x |
| 24 | 225.9 | 46.2 | 226.5 | 436.6 | 221.0 (1p) | 434.7 (2p) | 203.0 (2b) | 1.97x |
| 31 | 221.3 | 46.8 | 219.9 | 431.6 | 219.9 (1p) | 431.6 (2p) | 206.4 (2b) | 1.96x |
| 39 | 221.3 | 46.8 | 221.2 | 434.7 | 225.5 (1p) | 446.3 (2p) | 204.5 (2b) | 1.98x |
| 40 | 223.9 | 47.3 | 224.6 | 437.9 | 436.9 (2p) | 440.2 (2p) | 201.5 (2b) | 1.01x |

### 2B. Bulk Hashing Throughput (MiB/s, median of 9)

| Size | Keccak-256 | SHAKE256-384 (r=136) | SHA3-384 (r=104) | SHA3-384 / SHAKE256 | SHA-256 HW | SHA-384 HW |
|---:|---:|---:|---:|---:|---:|---:|
| 1 KiB | 551 MiB/s | 554 MiB/s | 447 MiB/s | 1.24x | 2,124 MiB/s | 1,094 MiB/s |
| 64 KiB | 601 MiB/s | 593 MiB/s | 459 MiB/s | 1.29x | 2,191 MiB/s | 1,246 MiB/s |
| 1 MiB | 595 MiB/s | **590 MiB/s** | **452 MiB/s** | **1.31x** | 2,161 MiB/s | **1,200 MiB/s** |

### 2C. Batched 16,384-Node Merkle Layer Rebuild (1T, ns/node, median of 9)

| Construction | Input (B) | 1T (ns/node) |
|---|---:|---:|
| `Keccak-256` (32B, `d = 0`) | 64 | 223.4 |
| `SHA-256 HW` (32B, `d = 0`) | 64 | 48.3 |
| `SHAKE256-320` (40B, `d = 0`) | 80 | 226.0 |
| `SHAKE256-384` (48B, `d = 0`) | 96 | 228.7 |
| `SHA3-384` (48B, `d = 0`) | 96 | 230.4 |
| `SHA-384 HW` (48B, `d = 0`) | 96 | 129.4 |
| `SHAKE256-384` (48B, `d = 8` domain tag) | 104 | **240.9** |
| `SHA3-384` (48B, `d = 8` domain tag, cliff) | 104 | **454.6** |
| `SHA-384 HW` (48B, `d = 8` domain tag) | 104 | **106.9** |

---

## 3. Foundry EVM Gas & Witness Bandwidth (32B vs 40B vs 48B)

Zero-dependency Foundry suite in [`evm/`](evm/) (`Solc 0.8.28`, optimizer 200 runs, Cancun, `9/9` passing). `verifyMerkle40` and `verifyMerkle48` use native `keccak256` (`30 + 6 * ceil(len/32) = 48` gas per compression for both 80B and 96B) to isolate the exact 1-word vs. 2-word EVM stack, memory, and storage-slot overhead.

| Operation | 32B (1 word/slot) | 40B (2 words/slots) | 48B (2 words/slots) | 40B vs 32B | 48B vs 40B |
|---|---:|---:|---:|---:|---:|
| `storeRoot` (cold `SSTORE`) | 44,208 gas | **66,796 gas** | **66,808 gas** | **+51.1%** | **+0.02% (+12)** |
| `loadRoot` (cold `SLOAD`) | 2,471 gas | **4,726 gas** | **4,636 gas** | **+91.3%** | **-1.9%** |
| `verifyMerkle` (depth 32, exec) | 6,304 gas | **8,443 gas** | **8,465 gas** | **+33.9%** | **+0.26% (+22)** |
| Depth-32 proof bytes | 1,024 B | 1,280 B | 1,536 B | +25.0% | +20.0% (+256 B) |
| EIP-7623 calldata floor (all non-zero, 40 gas/B) | 40,960 gas | 51,200 gas | 61,440 gas | +10,240 gas | +10,240 gas |
| CL SSZ chunks per `Root` (`BYTES_PER_CHUNK=32`) | 1 chunk | **2 chunks** | **2 chunks** | 2.00x | 1.00x |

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
forge test --gas-report -vv
```

## License

Dual-licensed under MIT or Apache-2.0.
