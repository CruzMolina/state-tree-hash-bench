/-!
# FIPS-202 Sponge Rate Cliffs, FIPS-180-4 Block Counts, and 32-Byte Word/Chunk Alignment

Exact arithmetic proofs of:
1. FIPS-202 `pad10*1` single-permutation thresholds and the `SHA3-384` 7-byte domain-tag cliff
   on 96-byte 2-to-1 Merkle nodes vs. `SHAKE256-384`'s 39-byte headroom.
2. FIPS-180-4 SHA-256 (2 blocks on a 64B node) vs. SHA-384 (1 block on a 96B node with 15B
   headroom).
3. Exact 32-byte EVM stack-word, storage-slot, and CL SSZ chunk spill parity between 40B and 48B.
-/

namespace StateTreeHash

/-! ## FIPS-202 Keccak-f[1600] sponge permutation counts -/

/-- Rate of SHA3-256 and SHAKE256 in bytes (`(1600 - 512) / 8 = 136`). -/
def RATE_SHAKE256 : Nat := 136

/-- Rate of SHA3-384 in bytes (`(1600 - 768) / 8 = 104`). -/
def RATE_SHA3_384 : Nat := 104

/-- Rate of SHA3-512 in bytes (`(1600 - 1024) / 8 = 72`). -/
def RATE_SHA3_512 : Nat := 72

/-- Exact number of Keccak-f[1600] permutations required by FIPS-202 `pad10*1`
(domain suffix `01` for SHA3 or `1111` for SHAKE, requiring at least 1 trailing byte)
to absorb a message of `len` bytes at byte-rate `rate > 0`. -/
def keccakPerms (rate len : Nat) : Nat :=
  len / rate + 1

theorem keccakPerms_eq_one_iff {rate len : Nat} (hr : 0 < rate) :
    keccakPerms rate len = 1 ↔ len < rate := by
  unfold keccakPerms
  constructor
  · intro h
    have hq : len / rate = 0 := by omega
    exact (Nat.div_eq_zero_iff_lt hr).mp hq
  · intro h
    rw [Nat.div_eq_of_lt h]

theorem keccakPerms_eq_two_iff {rate len : Nat} (hr : 0 < rate) :
    keccakPerms rate len = 2 ↔ rate ≤ len ∧ len < 2 * rate := by
  unfold keccakPerms
  have hdm := Nat.div_add_mod len rate
  have hml := Nat.mod_lt len hr
  constructor
  · intro h
    have hq : len / rate = 1 := by omega
    rw [hq] at hdm
    omega
  · rintro ⟨hlo, hhi⟩
    have hge1 : 1 ≤ len / rate := (Nat.le_div_iff_mul_le hr).mpr (by omega)
    have hlt2 : len / rate < 2 := (Nat.div_lt_iff_lt_mul hr).mpr (by omega)
    omega

/-- For a 96-byte 2-to-1 Merkle node (two 48-byte children) plus `d` domain/tweak bytes,
`SHA3-384` fits in 1 Keccak permutation iff `d ≤ 7`. -/
theorem sha3_384_merkle48_one_iff (d : Nat) :
    keccakPerms RATE_SHA3_384 (96 + d) = 1 ↔ d ≤ 7 := by
  rw [keccakPerms_eq_one_iff (by decide : 0 < RATE_SHA3_384)]
  unfold RATE_SHA3_384
  omega

/-- For `8 ≤ d ≤ 111` domain/tweak bytes on a 96-byte 2-to-1 Merkle node,
`SHA3-384` spills to 2 Keccak permutations (+100% permutation cost). -/
theorem sha3_384_merkle48_cliff {d : Nat} (hlo : 8 ≤ d) (hhi : d ≤ 111) :
    keccakPerms RATE_SHA3_384 (96 + d) = 2 := by
  rw [keccakPerms_eq_two_iff (by decide : 0 < RATE_SHA3_384)]
  unfold RATE_SHA3_384
  omega

/-- For a 96-byte 2-to-1 Merkle node plus `d` domain/tweak bytes,
`SHAKE256` (at 48-byte output, `r = 136 B`) fits in 1 Keccak permutation iff `d ≤ 39`. -/
theorem shake256_merkle48_one_iff (d : Nat) :
    keccakPerms RATE_SHAKE256 (96 + d) = 1 ↔ d ≤ 39 := by
  rw [keccakPerms_eq_one_iff (by decide : 0 < RATE_SHAKE256)]
  unfold RATE_SHAKE256
  omega

/-- Across the entire `[8, 39]`-byte domain/tweak/stem window on a 96-byte 2-to-1 Merkle node
(which covers 8-byte domain tags, 16-byte tree tweaks, and 31-byte EIP-7864 stems),
`SHA3-384` calls exactly 2x as many Keccak permutations as `SHAKE256-384`. -/
theorem sha3_384_double_shake256_on_domain_window {d : Nat} (hlo : 8 ≤ d) (hhi : d ≤ 39) :
    keccakPerms RATE_SHA3_384 (96 + d) = 2 * keccakPerms RATE_SHAKE256 (96 + d) := by
  have h1 : keccakPerms RATE_SHA3_384 (96 + d) = 2 := sha3_384_merkle48_cliff hlo (by omega)
  have h2 : keccakPerms RATE_SHAKE256 (96 + d) = 1 := (shake256_merkle48_one_iff d).mpr hhi
  omega

/-- For an 80-byte 2-to-1 Merkle node (two 40-byte children) plus `d` domain bytes,
`SHA3-384` truncated to 40B fits in 1 permutation iff `d ≤ 23`. -/
theorem sha3_384_merkle40_one_iff (d : Nat) :
    keccakPerms RATE_SHA3_384 (80 + d) = 1 ↔ d ≤ 23 := by
  rw [keccakPerms_eq_one_iff (by decide : 0 < RATE_SHA3_384)]
  unfold RATE_SHA3_384
  omega

/-- For an 80-byte 2-to-1 Merkle node plus `d` domain bytes,
`SHAKE256` (at 40-byte output) fits in 1 permutation iff `d ≤ 55`. -/
theorem shake256_merkle40_one_iff (d : Nat) :
    keccakPerms RATE_SHAKE256 (80 + d) = 1 ↔ d ≤ 55 := by
  rw [keccakPerms_eq_one_iff (by decide : 0 < RATE_SHAKE256)]
  unfold RATE_SHAKE256
  omega

/-- For a 64-byte 2-to-1 Merkle node (two 32-byte children) plus `d` domain bytes,
`SHA3-256` / `Keccak-256` (`r = 136 B`) fits in 1 permutation iff `d ≤ 71`. -/
theorem keccak256_merkle32_one_iff (d : Nat) :
    keccakPerms RATE_SHAKE256 (64 + d) = 1 ↔ d ≤ 71 := by
  rw [keccakPerms_eq_one_iff (by decide : 0 < RATE_SHAKE256)]
  unfold RATE_SHAKE256
  omega

/-- Exact bulk-absorption ratio between `SHA3-384` (`r = 104`) and `SHAKE256` (`r = 136`):
on `k` aligned LCM chunks (`136 * 104 * k = 14144 * k` bytes), the absorbed full blocks
satisfy `13 * sha3_blocks = 17 * shake_blocks` (a `+30.77%` permutation overhead for `SHA3-384`). -/
theorem sha3_384_vs_shake256_bulk_ratio (k : Nat) :
    13 * (keccakPerms RATE_SHA3_384 (136 * 104 * k) - 1) =
      17 * (keccakPerms RATE_SHAKE256 (136 * 104 * k) - 1) := by
  unfold keccakPerms RATE_SHA3_384 RATE_SHAKE256
  have h1 : 136 * 104 * k / 104 = 136 * k := by
    rw [show 136 * 104 * k = (136 * k) * 104 by omega, Nat.mul_div_cancel _ (by decide)]
  have h2 : 136 * 104 * k / 136 = 104 * k := by
    rw [show 136 * 104 * k = (104 * k) * 136 by omega, Nat.mul_div_cancel _ (by decide)]
  omega

/-! ## FIPS-180-4 SHA-256 vs. SHA-384 compression block counts -/

/-- Exact FIPS-180-4 SHA-256 compression count (64-byte block, 1 byte `0x80` + 8-byte bit length). -/
def sha256Blocks (len : Nat) : Nat :=
  (len + 8) / 64 + 1

/-- Exact FIPS-180-4 SHA-384/SHA-512 compression count (128-byte block, 1 byte `0x80` + 16-byte bit length). -/
def sha384Blocks (len : Nat) : Nat :=
  (len + 16) / 128 + 1

theorem sha256Blocks_eq_one_iff (len : Nat) :
    sha256Blocks len = 1 ↔ len ≤ 55 := by
  unfold sha256Blocks
  constructor
  · intro h
    have hq : (len + 8) / 64 = 0 := by omega
    have hlt := (Nat.div_eq_zero_iff_lt (by decide : 0 < 64)).mp hq
    omega
  · intro h
    have : len + 8 < 64 := by omega
    rw [Nat.div_eq_of_lt this]

/-- Standard FIPS-180-4 `SHA-256` on a 64-byte 2-to-1 Merkle node requires 2 compressions. -/
theorem sha256Blocks_merkle32 : sha256Blocks 64 = 2 := by
  decide

theorem sha384Blocks_eq_one_iff (len : Nat) :
    sha384Blocks len = 1 ↔ len ≤ 111 := by
  unfold sha384Blocks
  constructor
  · intro h
    have hq : (len + 16) / 128 = 0 := by omega
    have hlt := (Nat.div_eq_zero_iff_lt (by decide : 0 < 128)).mp hq
    omega
  · intro h
    have : len + 16 < 128 := by omega
    rw [Nat.div_eq_of_lt this]

/-- Standard FIPS-180-4 `SHA-384` on a 96-byte 2-to-1 Merkle node plus `d` domain bytes
fits in 1 compression iff `d ≤ 15` (more than 2x the 7-byte headroom of `SHA3-384`). -/
theorem sha384Blocks_merkle48_one_iff (d : Nat) :
    sha384Blocks (96 + d) = 1 ↔ d ≤ 15 := by
  rw [sha384Blocks_eq_one_iff]
  omega

/-! ## 32-byte EVM stack-word, storage-slot, and SSZ chunk alignment -/

/-- Number of 32-byte words (EVM stack words, EVM storage slots, or CL SSZ chunks)
required to store an `n`-byte digest (`ceil(n / 32)`). -/
def words32 (n : Nat) : Nat :=
  (n + 31) / 32

theorem words32_32 : words32 32 = 1 := by decide
theorem words32_40 : words32 40 = 2 := by decide
theorem words32_48 : words32 48 = 2 := by decide

/-- Every digest width strictly between 32 and 64 bytes (in particular both 40B and 48B)
spills into exactly 2 EVM stack words, 2 EVM storage slots, and 2 CL SSZ 32-byte chunks. -/
theorem words32_two_of_range {n : Nat} (hlo : 33 ≤ n) (hhi : n ≤ 64) :
    words32 n = 2 := by
  unfold words32
  have h1 : 1 ≤ (n + 31) / 32 := (Nat.le_div_iff_mul_le (by decide : 0 < 32)).mpr (by omega)
  have h2 : (n + 31) / 32 < 3 := (Nat.div_lt_iff_lt_mul (by decide : 0 < 32)).mpr (by omega)
  have hge2 : 2 ≤ (n + 31) / 32 := (Nat.le_div_iff_mul_le (by decide : 0 < 32)).mpr (by omega)
  omega

theorem words32_40_eq_words32_48 : words32 40 = words32 48 := by
  decide

/-- Cold `SSTORE` gas (zero-to-nonzero, 20,000 gas per 32-byte slot) to persist a single root. -/
def coldRootSstoreGas (digestBytes : Nat) : Nat :=
  20000 * words32 digestBytes

theorem coldRootSstoreGas_40_eq_48 :
    coldRootSstoreGas 40 = coldRootSstoreGas 48 ∧ coldRootSstoreGas 48 = 2 * coldRootSstoreGas 32 := by
  decide

/-! ## EIP-7864 PBT `StemNode` hashing (`stem || 0x00 || subtree_root`) and TurboSHAKE256 rounds -/

/-- Byte length of an EIP-7864 `StemNode` hash input: `stem || 0x00 || subtree_root`. -/
def pbtStemNodeBytes (stemBytes digestBytes : Nat) : Nat :=
  stemBytes + 1 + digestBytes

/-- With 48B tree hashes and a widened 47B stem (48B key = `47B stem || 1B subindex`),
`StemNode` input is 96B (`47 + 1 + 48`), hitting the exact same 7-byte `SHA3-384` cliff. -/
theorem pbt_stem_node_47_cliff (d : Nat) :
    pbtStemNodeBytes 47 48 = 96 ∧
      (keccakPerms RATE_SHA3_384 (pbtStemNodeBytes 47 48 + d) = 1 ↔ d ≤ 7) ∧
      (keccakPerms RATE_SHAKE256 (pbtStemNodeBytes 47 48 + d) = 1 ↔ d ≤ 39) := by
  refine ⟨by decide, ?_, ?_⟩
  · simpa [pbtStemNodeBytes] using sha3_384_merkle48_one_iff d
  · simpa [pbtStemNodeBytes] using shake256_merkle48_one_iff d

/-- With 48B tree hashes and a 48B stem (49B key = `48B stem || 1B subindex`, clearing 128b BHT),
`StemNode` input is 97B: `SHA3-384` fits in 1 perm iff `d ≤ 6`, vs `d ≤ 38` for `SHAKE256`. -/
theorem pbt_stem_node_48_cliff (d : Nat) :
    pbtStemNodeBytes 48 48 = 97 ∧
      (keccakPerms RATE_SHA3_384 (pbtStemNodeBytes 48 48 + d) = 1 ↔ d ≤ 6) ∧
      (keccakPerms RATE_SHAKE256 (pbtStemNodeBytes 48 48 + d) = 1 ↔ d ≤ 38) := by
  refine ⟨by decide, ?_, ?_⟩
  · rw [keccakPerms_eq_one_iff (by decide : 0 < RATE_SHA3_384)]
    unfold pbtStemNodeBytes RATE_SHA3_384
    omega
  · rw [keccakPerms_eq_one_iff (by decide : 0 < RATE_SHAKE256)]
    unfold pbtStemNodeBytes RATE_SHAKE256
    omega

/-- With 48B tree hashes and a 63B stem (64B = 2 exact EVM words key = `63B stem || 1B subindex`),
`StemNode` input is 112B: `SHA3-384` (`r = 104 B`) spills to 2 permutations even at `d = 0`,
while `SHAKE256` / `TurboSHAKE256` (`r = 136 B`) still fit in 1 permutation up to `d ≤ 23`. -/
theorem pbt_stem_node_63_zero_tag_spill (d : Nat) :
    pbtStemNodeBytes 63 48 = 112 ∧
      keccakPerms RATE_SHA3_384 (pbtStemNodeBytes 63 48) = 2 ∧
      (keccakPerms RATE_SHAKE256 (pbtStemNodeBytes 63 48 + d) = 1 ↔ d ≤ 23) := by
  refine ⟨by decide, by decide, ?_⟩
  rw [keccakPerms_eq_one_iff (by decide : 0 < RATE_SHAKE256)]
  unfold pbtStemNodeBytes RATE_SHAKE256
  omega

/-- Total Keccak rounds per 96B Merkle node compression:
- `TurboSHAKE256-384` (RFC 9861, `Keccak-p[1600, 12]`, `r = 136 B`): `12` rounds for all `d ≤ 39`.
- `SHA3-384` (`Keccak-f[1600]`, 24 rounds, `r = 104 B`): `24` rounds for `d ≤ 7` (`2x`),
  jumping to `48` rounds for `8 ≤ d ≤ 39` (`4x` TurboSHAKE256 rounds). -/
theorem turboshake256_rounds_vs_sha3_384 {d : Nat} :
    (d ≤ 7 →
      12 * keccakPerms RATE_SHAKE256 (96 + d) = 12 ∧
      24 * keccakPerms RATE_SHA3_384 (96 + d) = 24) ∧
    (8 ≤ d → d ≤ 39 →
      12 * keccakPerms RATE_SHAKE256 (96 + d) = 12 ∧
      24 * keccakPerms RATE_SHA3_384 (96 + d) = 48) := by
  constructor
  · intro h
    have h1 := (shake256_merkle48_one_iff d).mpr (by omega)
    have h2 := (sha3_384_merkle48_one_iff d).mpr h
    omega
  · intro hlo hhi
    have h1 := (shake256_merkle48_one_iff d).mpr hhi
    have h2 := sha3_384_merkle48_cliff hlo (by omega)
    omega

end StateTreeHash
