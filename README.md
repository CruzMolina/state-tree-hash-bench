# `state-tree-hash-bench`

Quantitative benchmarks and zero-dependency Lean 4 arithmetic proofs evaluating [Vitalik Buterin's Dec 10, 2026 proposal](https://x.com/VitalikButerin/status/2130830849767829834) and [ethresear.ch/t/26397](https://ethresear.ch/t/sha3-384-vs-shake256-384-and-40b-vs-48b-for-100-year-ethereum-state-trees-sponge-cliffs-evm-spill-and-benchmarks/26397) follow-ups on hardening Ethereum's EL and CL state trees for 100-year ossification (`SHA3-384` vs. `SHAKE256-384` vs. `TurboSHAKE256-384`, 40B vs. 48B digests, and widening storage/PBT keys beyond 32 bytes).

![State-Tree Hash Benchmark](assets/state_tree_hash_bench.png)

## Headline Findings

1. **`SHA3-384` (`r = 104 B`, `c = 768`) hits a sharp 7-byte cliff on 48B 2-to-1 Merkle nodes, while `SHAKE256-384` (`r = 136 B`, `c = 512`) and `TurboSHAKE256-384` (RFC 9861, 12 rounds) avoid it.**
   - A 2-to-1 Merkle compression of two 48-byte children is `96 B`. Under FIPS-202 `pad10*1`, `SHA3-384` (`r = 104 B`) fits in 1 Keccak permutation iff domain/tweak overhead `d <= 7` bytes. At `d = 8` bytes, `SHA3-384` spills to **2 permutations (+100% STARK Keccak cost; `419.8 ns` vs `221.8 ns` = `1.89x` vs `SHAKE256-384`, and `3.50x` vs `119.9 ns` `TurboSHAKE256-384` on Apple M2 Pro)**.
   - FIPS-202 `SHAKE256` at 48-byte output (`c = 512`, `r = 136 B`) has the **exact same collision resistance** as `SHA3-384`: `192b` classical collision, `128b` idealized query-only quantum BHT collision, `153.6b` memory-bounded quantum CNS collision, and `192b` memory-bounded CNS quantum preimage resistance (proved in [`StateTreeHash/SecurityBounds.lean`](StateTreeHash/SecurityBounds.lean)).
   - *Exact FIPS 202 Table 4 preimage & capacity distinction:* Because a sponge of capacity `c` admits inner-state meet-in-the-middle preimage attacks in `2^(c/2)` classically and `2^(c/3)` under query-only BHT (`2^(2c/5)` under CNS), `SHAKE256-384` (`c = 512`) gives `256b` classical preimage and `170.7b` query-only BHT preimage (vs. `384b` and `192b` for `SHA3-384`), still **42 bits above** the 128-bit quantum target.

2. **`TurboSHAKE256-384` (IETF RFC 9861, `Keccak-p[1600, 12]`) nearly ties ARMv8 hardware `SHA-384` in portable software and cuts STARK rounds 2x to 4x vs `SHA3-384`, with a 100-year round-margin trade-off.**
   - In pure portable Rust on Apple M2 Pro, `TurboSHAKE256-384` runs at **`116.9–122.1 ns`** across `d = 0..39` (`1.85x` faster than `SHA3-384` at `d = 0..7`, **`3.47x–3.60x`** faster across `d = 8..39`, and `1.6x` faster than hardware `SHA-384 HW` across `d = 16..39`), reaching **`1,249 MiB/s`** bulk (`1 MiB`, within `2.8%` of ARMv8 `SHA-384 HW` at `1,285 MiB/s`) and `22.4 ns/node` batched 12T at `d = 8` (vs `61.6 ns/node` for `SHA3-384`).
   - *100-year ossification caveat:* Best published Keccak Crunchy Contest attacks reach **6-round practical collisions on `Keccak-f[1600]`** (`c = 160`, Song, Liao, and Guo, CRYPTO 2017; theoretical 6-round collisions also apply to `SHAKE128`/`Keccak-256`) and **5-round practical preimages on `Keccak-f[800]`** (`r = 640, c = 160`, Lin et al., 2025/2026). That gives 12-round `TurboSHAKE256` a `2.0x` collision round margin (vs `4.0x` for 24-round `SHAKE256`), and `TurboSHAKE256` is IETF RFC 9861 rather than NIST FIPS 202.

3. **On the EVM and CL SSZ, 40-byte digests pay the full 48-byte 2-word/2-slot transition tax without clearing 128-bit BHT quantum collision security.**
   - Every digest strictly wider than 32 bytes spills into **2 EVM stack words**, **2 EVM storage slots**, and **2 CL SSZ 32-byte chunks**, and overflows Solidity's `0x00..0x40` scratch space.
   - Pure EVM execution gas (`Solc 0.8.28`, Cancun, dedicated full `bytes32` tail slots): moving `32B -> 40B` doubles cold `SSTORE` (`22,492 -> 44,811` gas, `+99.2%`), nearly doubles cold `SLOAD` (`2,471 -> 4,708` gas, `+90.5%`), and raises depth-32 Merkle verification from `6,304` to `8,443` gas (`+33.9%`). Moving `40B -> 48B` has **identical 2-slot cost** (`44,739` gas `storeRoot`, `8,465` gas depth-32 verify; `+256 B` calldata at depth 32) while upgrading BHT collision security from `106.7b` to `128b`.

4. **Widening keys at PBT (`EIP-7864`) time: 31B stems are weaker than 32B MPT keys, Solidity 2-key splits double transfer gas and still fail on 1-key collisions, and 63B stems spill both `SHA3-384` and `SHA-384 HW` at `d = 0`.**
   - EIP-7864's current 31-byte (`248b`) stem has only `124b` classical / `82.7b` BHT / `99.2b` CNS collision security (weaker than 32B MPT keys). Widening to a **48B stem** (`49B` key) clears `128b` BHT, and a **63B stem** (`64B` = 2 EVM words) reaches `168b` BHT / `201.6b` CNS under `c = 512`.
   - For EIP-7864 `StemNode` hashing (`stem || 0x00 || 48B subtree_root`), a 63B stem produces a **`112 B` input**: both `SHA3-384` (`r = 104 B`, `418.4 ns`, 2p) and `SHA-384 HW` (`111 B` 1-block cap, `200.3 ns`, 2b) spill even at `d = 0`, while `SHAKE256-384` (`219.7 ns`, 1p) and `TurboSHAKE256-384` (`117.4 ns`, 1p) stay 1 permutation with `23 B` of headroom left.
   - In [`WideKeyBench.sol`](evm/src/WideKeyBench.sol), simulating `>32B` keys in Solidity by mirroring an ERC-20 balance across two 32-byte keys nearly doubles pure execution gas (`10,868 -> 21,320` gas existing recipient, `+96.2%`; `27,968 -> 55,520` gas new recipient, `+98.5%`) and **still breaks on a single-key collision** (verified in `test_splitKey_singleKeyCollision_causesDoS`). Pairing wide PBT stems with a native wide-key or memory-keyed `SLOAD_BYTES` / `SSTORE_BYTES` opcode avoids the 2-slot key duplication and removes the inner EVM `keccak256`.

![PBT Wide Keys and Split-Key ERC-20 Gas](assets/pbt_wide_keys_and_turboshake.png)

---

## 1. Security Bounds Summary (Proved in Lean 4, FIPS 202 Table 4)

Verified in [`StateTreeHash/SecurityBounds.lean`](StateTreeHash/SecurityBounds.lean) (`0 sorry`, `0` external deps, standard axioms only):

| Digest / Key Target | Width | Cap `c` | Rate `r` | Classical Coll | Quantum BHT Coll | Quantum CNS Coll | Classical Preimage | BHT Preimage | CNS Preimage |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ETH Address` (20 B) | 160 b | 512 b | 136 B | **80 b** | **53 b** | **64 b** | 160 b | **80 b** | **80 b** |
| `EIP-7864 PBT Stem` (31 B) | 248 b | 512 b | 136 B | **124 b** | **82 b** | **99 b** | 248 b | 124 b | 124 b |
| `Keccak-256 / SHA3-256` (32 B) | 256 b | 512 b | 136 B | 128 b | 85 b | 102 b | 256 b | 128 b | 128 b |
| `SHAKE256-320` (40 B) | 320 b | 512 b | 136 B | 160 b | 106 b | **128 b** | 256 b | 160 b | 160 b |
| `PBT Stem 47B` (48B key) | 376 b | 512 b | 136 B | 188 b | 125 b | 150 b | 256 b | 170 b | 188 b |
| **`SHAKE256 / TurboSHAKE-384` (48 B)** | **384 b** | **512 b** | **136 B** | **192 b** | **128 b** | **153 b** | **256 b** | **170 b** | **192 b** |
| `SHA3-384` (48 B) | 384 b | 768 b | 104 B | 192 b | 128 b | 153 b | 384 b | 192 b | 192 b |
| `PBT Stem 63B` (64B = 2 words) | 504 b | 512 b | 136 B | 252 b | 168 b | 201 b | 256 b | 170 b | 204 b |

*(Floor integers proved in Lean 4; exact fractions include `248/3 = 82.7`, `320/3 = 106.7`, `376/3 = 125.3`, `768/5 = 153.6`, `512/3 = 170.7`, `1008/5 = 201.6`.)*

---

## 2. Native Apple M2 Pro (`aarch64`) Benchmarks

Zero-dependency Rust implementation in [`bench/`](bench/) (`FEAT_SHA256=true`, `FEAT_SHA512=true`, 12 cores, `p10` [2nd fastest] of 15 trials, all NIST FIPS-202, IETF RFC 9861 `TurboSHAKE256`, and FIPS-180-4 KATs passing).

### 2A. 2-to-1 Merkle Node Compression vs. Domain/Tweak Overhead `d` (ns/op)

| Domain `d` (B) | Keccak-256 (64+d) | SHA-256 HW (64+d) | SHAKE256-384 (96+d) | TurboSHAKE256-384 (96+d) | SHA3-384 (96+d) | SHA-384 HW (96+d) | SHA3 / SHAKE | SHA3 / Turbo |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 217.1 | 46.2 | 217.9 (1p) | **116.9 (1p)** | 216.6 (1p) | 99.0 (1b) | 0.99x | 1.85x |
| 1 | 214.9 | 47.0 | 220.3 (1p) | **117.4 (1p)** | 217.5 (1p) | 100.6 (1b) | 0.99x | 1.85x |
| 7 | 218.1 | 44.7 | 221.2 (1p) | **117.8 (1p)** | 217.1 (1p) | 100.0 (1b) | 0.98x | 1.84x |
| **8** | 216.4 | 44.7 | **221.8 (1p)** | **119.9 (1p)** | **419.8 (2p)** | **99.7 (1b)** | **1.89x** | **3.50x** |
| 15 | 216.8 | 44.5 | 220.6 (1p) | 117.3 (1p) | 418.9 (2p) | 99.6 (1b) | 1.90x | 3.57x |
| 16 | 215.8 | 44.8 | 222.3 (1p) | **118.8 (1p)** | 417.4 (2p) | 194.1 (2b) | 1.88x | 3.51x |
| 23 | 220.3 | 48.3 | 225.2 (1p) | 117.3 (1p) | 418.8 (2p) | 195.0 (2b) | 1.86x | 3.57x |
| 24 | 218.8 | 44.2 | 219.5 (1p) | 117.9 (1p) | 421.7 (2p) | 195.6 (2b) | 1.92x | 3.58x |
| 31 | 224.7 | 44.9 | 221.4 (1p) | 122.1 (1p) | 423.7 (2p) | 199.0 (2b) | 1.91x | 3.47x |
| 39 | 217.3 | 44.6 | 220.9 (1p) | **117.1 (1p)** | 420.9 (2p) | 194.9 (2b) | 1.91x | **3.60x** |
| 40 | 217.0 | 44.5 | 441.9 (2p) | 223.6 (2p) | 427.7 (2p) | 205.5 (2b) | 0.97x | 1.91x |

### 2B. Bulk Hashing Throughput (MiB/s, p10 of 15)

| Size | Keccak-256 | SHAKE256-384 (r=136) | TurboSHAKE256-384 (12r) | SHA3-384 (r=104) | SHA-256 HW | SHA-384 HW |
|---:|---:|---:|---:|---:|---:|---:|
| 1 KiB | 555 MiB/s | 542 MiB/s | **1,133 MiB/s** | 460 MiB/s | 1,930 MiB/s | 988 MiB/s |
| 64 KiB | 622 MiB/s | 584 MiB/s | **1,245 MiB/s** | 485 MiB/s | 2,243 MiB/s | 1,292 MiB/s |
| 1 MiB | 619 MiB/s | **585 MiB/s** | **1,249 MiB/s** | **484 MiB/s** | 2,237 MiB/s | **1,285 MiB/s** |

### 2C. Batched 16,384-Node Merkle Layer Rebuild (ns/node, p10 of 15)

| Construction | Input (B) | 1T (ns/node) | 12T (ns/node) |
|---|---:|---:|---:|
| `Keccak-256` (32B, `d = 0`) | 64 | 220.8 | 35.3 |
| `SHA-256 HW` (32B, `d = 0`) | 64 | 48.5 | 14.0 |
| `SHAKE256-320` (40B, `d = 0`) | 80 | 226.9 | 42.9 |
| `SHAKE256-384` (48B, `d = 0`) | 96 | 223.8 | 35.6 |
| `TurboSHAKE256-384` (48B, `d = 0`) | 96 | **118.8** | **22.1** |
| `SHA3-384` (48B, `d = 0`) | 96 | 217.1 | 35.8 |
| `SHA-384 HW` (48B, `d = 0`) | 96 | **101.4** | **20.4** |
| `SHAKE256-384` (48B, `d = 8` tag) | 104 | **221.5** | **35.6** |
| `TurboSHAKE256-384` (48B, `d = 8` tag) | 104 | **121.4** | **22.4** |
| `SHA3-384` (48B, `d = 8` tag, cliff) | 104 | **420.0** | **61.6** |
| `SHA-384 HW` (48B, `d = 8` tag) | 104 | **102.8** | **21.2** |

### 2D. EIP-7864 PBT `StemNode` Hash (`stem || 0x00 || 48B subtree_root`, `d = 0`, ns/op)

| Stem Width | Key Width | Input (B) | SHAKE256-384 | TurboSHAKE256-384 | SHA3-384 | SHA-384 HW |
|---|---:|---:|---:|---:|---:|---:|
| 31B (current EIP-7864) | 32 B | 80 B | 218.2 (1p) | 116.0 (1p) | 218.1 (1p) | 100.1 (1b) |
| 47B (48B key) | 48 B | 96 B | 216.8 (1p) | 116.8 (1p) | 214.1 (1p) | 98.1 (1b) |
| 48B (49B key, 128b BHT) | 49 B | 97 B | 219.1 (1p) | 118.1 (1p) | 217.4 (1p) | 100.9 (1b) |
| **63B (64B = 2 EVM words)** | **64 B** | **112 B** | **219.7 (1p)** | **117.4 (1p)** | **418.4 (2p)** | **200.3 (2b)** |

---

## 3. Foundry EVM Gas Benchmarks (`15/15` Tests Passing)

Zero-dependency Foundry suite in [`evm/`](evm/) (`Solc 0.8.28`, optimizer 200 runs, Cancun). All gas figures below are **pure EVM execution gas** (excluding the 21,000 base transaction fee).

### 3A. Digest Width Spill (`MerkleBench.sol`: 32B vs 40B vs 48B)

| Operation | 32B (1 word/slot) | 40B (2 words/slots) | 48B (2 words/slots) | 40B vs 32B | 48B vs 40B |
|---|---:|---:|---:|---:|---:|
| `storeRoot` (cold `SSTORE`, exec)* | 22,492 gas | **44,811 gas** | **44,739 gas** | **+99.2% (1.99x)** | **identical (<0.2%)** |
| `loadRoot` (cold `SLOAD`, exec) | 2,471 gas | **4,708 gas** | **4,618 gas** | **+90.5% (1.91x)** | **identical (<2%)** |
| `verifyMerkle` (depth 32, exec)** | 6,304 gas | **8,443 gas** | **8,465 gas** | **+33.9% (+2,139)** | **identical (+0.26%)** |
| Depth-32 proof bytes | 1,024 B | 1,280 B | 1,536 B | +25.0% | +20.0% (+256 B) |
| EIP-7623 calldata floor (all non-zero, 40 gas/B) | 40,960 gas | 51,200 gas | 61,440 gas | +10,240 gas | +10,240 gas |
| CL SSZ chunks per `Root` (`BYTES_PER_CHUNK=32`) | 1 chunk | **2 chunks** | **2 chunks** | 2.00x | 1.00x |

*\*`storeRoot40` / `storeRoot48` store the tail in a dedicated full `bytes32` slot to avoid Solc's sub-word `SLOAD`-mask-`SSTORE` penalty (`+2,100` extra cold `SLOAD` gas if declared as `bytes8`/`bytes16` struct fields). Tx-inclusive `forge test --gas-report` reports `44,208 / 66,751 / 66,775` gas.*

*\*\*`verifyMerkle40` / `verifyMerkle48` uses native `keccak256` (`48` gas for 80B/96B vs `42` gas for 64B) plus 6 gas/level (`192` gas total) of `shl + and` tail simulation, leaving `~1,947` to `1,969` gas (`+31%`) of pure 2-word EVM stack/memory/calldata overhead.*

### 3B. Storage-Key Width (`WideKeyBench.sol`: Standard 1-Key ERC-20 vs. Solidity 2-Key Split)

Measured via `forge test --no-isolate --match-contract WideKeyBenchTest -vvvv` (pure inner execution gas; tx-inclusive `forge --gas-report` in parentheses):

| ERC-20 Transfer Case | Standard 1-Key (`32B`) | Solidity 2-Key Mirror (`2 x 32B`) | Overhead | Single 32B Key Collision (`85b BHT`) |
|---|---:|---:|---:|---|
| Existing recipient (warm updates) | 10,868 gas (32,448 tx) | **21,320 gas** (42,900 tx) | **+96.2% (+10,452)** | Mirror mismatch -> permanent DoS (`SplitKeyCorrupted`) |
| New recipient (zero -> non-zero) | 27,968 gas (49,560 tx) | **55,520 gas** (77,112 tx) | **+98.5% (+27,552)** | Mirror mismatch -> permanent DoS (`SplitKeyCorrupted`) |

---

## Reproduce

```bash
# 1. Lean 4 proofs (0 sorry, 0 external deps)
lake build --wfail

# 2. Native ARMv8 Rust KATs (NIST FIPS-202, RFC 9861 TurboSHAKE256, FIPS-180-4) + benchmarks
cd bench
cargo test --target aarch64-apple-darwin
cargo run --release --target aarch64-apple-darwin

# 3. Foundry EVM gas benchmarks (15 tests across MerkleBench + WideKeyBench)
cd ../evm
forge inspect MerkleBench gasEstimates
forge test --no-isolate --match-contract WideKeyBenchTest -vvvv
forge test --gas-report -vv
```

## License

Dual-licensed under MIT or Apache-2.0.
