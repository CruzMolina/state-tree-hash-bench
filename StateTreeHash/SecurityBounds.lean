/-!
# Classical and Quantum Security Bounds for Sponge Digests (`SHA3-384` vs. `SHAKE256` vs. 40B vs. 32B)

Formalizes the integer floor security exponents (in bits) for:
- Classical collision resistance (`min(n/2, c/2)`)
- Idealized query-only quantum collision resistance, BHT (`min(n/3, c/3)`)
- Memory-bounded quantum collision resistance, CNS (`min(2n/5, 2c/5)`)
- Quantum Grover preimage / 2nd-preimage resistance (`min(n/2, c/2)`)
- Inner-capacity sponge indifferentiability margin (`c/2` classical, `c/3` BHT, `2c/5` CNS)

Key proved results:
1. Whenever `outBits ≤ capBits`, all four external security metrics depend ONLY on `outBits`;
   raising capacity from `512` (`SHAKE256-384`) to `768` (`SHA3-384`) yields zero improvement
   on any of them while cutting sponge rate by 32 bytes/block (`136 B -> 104 B`).
2. `SHA3-384`'s extra capacity (`c = 768` vs. `512`) buys extra sponge-indifferentiability /
   inner-state multi-target margin (`256b` vs. `170b` BHT), stated explicitly.
3. Exact 32B / 40B / 48B security tiers and the 160-bit Ethereum address gap.
-/

namespace StateTreeHash

/-- Parameters of a Keccak-f[1600] sponge hash (`outBits` = digest width, `capBits` = capacity). -/
structure SpongeParams where
  outBits : Nat
  capBits : Nat
  deriving DecidableEq, Repr

/-- Standard FIPS-202 parameter sets (plus 40-byte truncated variants). -/
def SHA3_256 : SpongeParams := ⟨256, 512⟩
def SHAKE256_320 : SpongeParams := ⟨320, 512⟩
def SHA3_384_TRUNC40 : SpongeParams := ⟨320, 768⟩
def SHAKE256_384 : SpongeParams := ⟨384, 512⟩
def SHA3_384 : SpongeParams := ⟨384, 768⟩
def ETH_ADDRESS_160 : SpongeParams := ⟨160, 512⟩

/-- Sponge byte rate for Keccak-f[1600] (`(1600 - c) / 8`). -/
def SpongeParams.rateBytes (p : SpongeParams) : Nat :=
  (1600 - p.capBits) / 8

/-- Classical birthday collision resistance exponent in bits: `min(n/2, c/2)`. -/
def classicalCollision (p : SpongeParams) : Nat :=
  min (p.outBits / 2) (p.capBits / 2)

/-- Idealized query-only quantum BHT collision exponent in bits: `min(n/3, c/3)`. -/
def quantumBHT (p : SpongeParams) : Nat :=
  min (p.outBits / 3) (p.capBits / 3)

/-- Realistic memory-bounded quantum CNS collision exponent in bits: `min(2n/5, 2c/5)`. -/
def quantumCNS (p : SpongeParams) : Nat :=
  min (2 * p.outBits / 5) (2 * p.capBits / 5)

/-- Quantum Grover preimage / second-preimage exponent in bits: `min(n/2, c/2)`. -/
def quantumGrover (p : SpongeParams) : Nat :=
  min (p.outBits / 2) (p.capBits / 2)

/-- Inner-state sponge indifferentiability exponent: classical `c/2` and quantum BHT `c/3`. -/
def innerCapClassical (p : SpongeParams) : Nat := p.capBits / 2
def innerCapQuantumBHT (p : SpongeParams) : Nat := p.capBits / 3
def innerCapQuantumCNS (p : SpongeParams) : Nat := 2 * p.capBits / 5

/-- General dominance lemma: whenever capacity is at least the output length (`n ≤ c`),
every external collision and preimage bound is completely determined by `outBits` alone. -/
theorem sponge_output_bound_of_out_le_cap (p : SpongeParams) (h : p.outBits ≤ p.capBits) :
    classicalCollision p = p.outBits / 2 ∧
      quantumBHT p = p.outBits / 3 ∧
      quantumCNS p = 2 * p.outBits / 5 ∧
      quantumGrover p = p.outBits / 2 := by
  unfold classicalCollision quantumBHT quantumCNS quantumGrover
  have h2 : p.outBits / 2 ≤ p.capBits / 2 := Nat.div_le_div_right h
  have h3 : p.outBits / 3 ≤ p.capBits / 3 := Nat.div_le_div_right h
  have h5 : 2 * p.outBits / 5 ≤ 2 * p.capBits / 5 := Nat.div_le_div_right (by omega)
  exact ⟨Nat.min_eq_left h2, Nat.min_eq_left h3, Nat.min_eq_left h5, Nat.min_eq_left h2⟩

/-- `SHAKE256` with 48-byte output (`c = 512`, `r = 136 B`) achieves the EXACT same
classical collision (192b), quantum BHT (128b), quantum CNS (153b), and quantum Grover (192b)
security levels as `SHA3-384` (`c = 768`, `r = 104 B`), while giving +32 bytes/block of rate. -/
theorem shake256_384_matches_sha3_384 :
    classicalCollision SHAKE256_384 = classicalCollision SHA3_384 ∧
      quantumBHT SHAKE256_384 = quantumBHT SHA3_384 ∧
      quantumCNS SHAKE256_384 = quantumCNS SHA3_384 ∧
      quantumGrover SHAKE256_384 = quantumGrover SHA3_384 ∧
      SHAKE256_384.rateBytes = 136 ∧
      SHA3_384.rateBytes = 104 := by
  decide

/-- Honest capacity distinction: `SHA3-384`'s extra 256 bits of capacity (`768` vs. `512`)
increases inner-state sponge indifferentiability margin from 256b to 384b classical
(and 170b to 256b BHT, 204b to 307b CNS), even though `c = 512` already strictly exceeds
the 128-bit BHT / 153-bit CNS / 192-bit classical output collision limits. -/
theorem sha3_384_extra_capacity_margin :
    innerCapClassical SHAKE256_384 = 256 ∧
      innerCapClassical SHA3_384 = 384 ∧
      innerCapQuantumBHT SHAKE256_384 = 170 ∧
      innerCapQuantumBHT SHA3_384 = 256 ∧
      innerCapQuantumCNS SHAKE256_384 = 204 ∧
      innerCapQuantumCNS SHA3_384 = 307 ∧
      quantumBHT SHAKE256_384 < innerCapQuantumBHT SHAKE256_384 ∧
      classicalCollision SHAKE256_384 < innerCapClassical SHAKE256_384 := by
  decide

/-- Exact 128-bit quantum threshold separation across 32B, 40B, and 48B digests:
- 32B (`SHA3-256`): misses 128-bit under both BHT (85b) and CNS (102b)
- 40B (`SHAKE256-320`): hits 128-bit under CNS (128b), misses under query-only BHT (106b)
- 48B (`SHAKE256-384` / `SHA3-384`): clears 128-bit under BHT (128b), CNS (153b), classical (192b) -/
theorem digest_width_security_tiers :
    (classicalCollision SHA3_256 = 128 ∧ quantumBHT SHA3_256 = 85 ∧ quantumCNS SHA3_256 = 102) ∧
      (classicalCollision SHAKE256_320 = 160 ∧ quantumBHT SHAKE256_320 = 106 ∧
        quantumCNS SHAKE256_320 = 128) ∧
      (classicalCollision SHAKE256_384 = 192 ∧ quantumBHT SHAKE256_384 = 128 ∧
        quantumCNS SHAKE256_384 = 153) := by
  decide

/-- 160-bit Ethereum address security gap relative to a 48-byte state tree:
80-bit classical collision (112 bits below 48B), 53-bit BHT quantum collision (75 bits below),
64-bit CNS quantum collision (89 bits below), and 80-bit Grover preimage (112 bits below). -/
theorem address_160_security_gap :
    classicalCollision ETH_ADDRESS_160 = 80 ∧
      quantumBHT ETH_ADDRESS_160 = 53 ∧
      quantumCNS ETH_ADDRESS_160 = 64 ∧
      quantumGrover ETH_ADDRESS_160 = 80 ∧
      classicalCollision SHAKE256_384 - classicalCollision ETH_ADDRESS_160 = 112 ∧
      quantumBHT SHAKE256_384 - quantumBHT ETH_ADDRESS_160 = 75 ∧
      quantumCNS SHAKE256_384 - quantumCNS ETH_ADDRESS_160 = 89 := by
  decide

end StateTreeHash
