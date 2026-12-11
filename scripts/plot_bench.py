import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10.5,
    "axes.titlesize": 12,
    "axes.titleweight": "bold",
    "axes.labelsize": 10.5,
    "axes.edgecolor": "#cccccc",
    "axes.linewidth": 0.9,
})

# ==============================================================================
# Figure 1: Main 2-panel benchmark (now including RFC 9861 TurboSHAKE256-384)
# ==============================================================================
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.4, 5.4), dpi=220)
fig.patch.set_facecolor("white")

d = np.array([0, 1, 7, 8, 15, 16, 23, 24, 31, 39, 40])
sha3_384 = np.array([216.6, 217.5, 217.1, 419.8, 418.9, 417.4, 418.8, 421.7, 423.7, 420.9, 427.7])
shake256_384 = np.array([217.9, 220.3, 221.2, 221.8, 220.6, 222.3, 225.2, 219.5, 221.4, 220.9, 441.9])
turboshake_384 = np.array([116.9, 117.4, 117.8, 119.9, 117.3, 118.8, 117.3, 117.9, 122.1, 117.1, 223.6])
sha384_hw = np.array([99.0, 100.6, 100.0, 99.7, 99.6, 194.1, 195.0, 195.6, 199.0, 194.9, 205.5])
sha256_hw = np.array([46.2, 47.0, 44.7, 44.7, 44.5, 44.8, 48.3, 44.2, 44.9, 44.6, 44.5])

ax1.axvspan(8, 39, color="#fee2e2", alpha=0.50, zorder=0, label="2x SHA3-384 cliff (d = 8..39 B)")
ax1.plot(d, sha3_384, marker="o", linewidth=2.3, markersize=5.2, color="#dc2626", label="SHA3-384 (24r, r=104 B, c=768)")
ax1.plot(d, shake256_384, marker="s", linewidth=2.3, markersize=5.2, color="#2563eb", label="SHAKE256-384 (24r, r=136 B, c=512)")
ax1.plot(d, turboshake_384, marker="P", linewidth=2.3, markersize=5.8, color="#7c3aed", label="TurboSHAKE256-384 (12r, RFC 9861)")
ax1.plot(d, sha384_hw, marker="^", linewidth=2.0, markersize=5.0, color="#059669", label="SHA-384 (ARMv8 FEAT_SHA512 HW)")
ax1.plot(d, sha256_hw, marker="d", linewidth=1.5, linestyle="--", markersize=4.2, color="#6b7280", label="SHA-256 32B baseline (HW)")

ax1.annotate(
    "SHA3-384 spills to 2 perms at d = 8 B\n420 ns vs 222 ns SHAKE256 (1.89x)\nvs 120 ns TurboSHAKE256 (3.50x)",
    xy=(8, 419.8), xytext=(10.8, 332),
    fontsize=8.5, fontweight="bold", color="#991b1b",
    bbox=dict(boxstyle="round,pad=0.35", facecolor="#fff5f5", edgecolor="#dc2626", lw=0.9),
    arrowprops=dict(arrowstyle="->", color="#dc2626", lw=1.3),
)
ax1.annotate(
    "TurboSHAKE256 (12r, portable):\n117–122 ns through d = 39 B",
    xy=(15, 117.3), xytext=(13.5, 248),
    fontsize=8.3, fontweight="bold", color="#5b21b6",
    bbox=dict(boxstyle="round,pad=0.30", facecolor="#f5f3ff", edgecolor="#7c3aed", lw=0.8),
    arrowprops=dict(arrowstyle="->", color="#7c3aed", lw=1.2),
)

ax1.set_title("A. 48B 2-to-1 Merkle Node Cliff (Apple M2 Pro, ns/op)")
ax1.set_xlabel("Domain Tag / Tweak / Stem Overhead d (bytes on top of 96B node)")
ax1.set_ylabel("Latency (ns / compression, p10 of 15 trials)")
ax1.set_xlim(-1, 41.5)
ax1.set_ylim(0, 505)
ax1.grid(True, linestyle=":", alpha=0.5)
ax1.legend(loc="lower right", fontsize=7.5, framealpha=0.95)

metrics = [
    "storeRoot\n(Cold SSTORE exec)",
    "loadRoot\n(Cold SLOAD exec)",
    "verifyMerkle\n(Depth 32 exec*)",
]
g32 = [22.492, 2.471, 6.304]
g40 = [44.811, 4.708, 8.443]
g48 = [44.739, 4.618, 8.465]

x = np.arange(len(metrics))
w = 0.25

b1 = ax2.bar(x - w, g32, width=w, color="#64748b", label="32B (1 word/slot | 85b BHT, 102b CNS)")
b2 = ax2.bar(x,     g40, width=w, color="#f59e0b", label="40B (2 words/slots | 106b BHT, 128b CNS)")
b3 = ax2.bar(x + w, g48, width=w, color="#2563eb", label="48B (2 words/slots | 128b BHT, 153b CNS)")

for bars, vals in [(b1, g32), (b2, g40), (b3, g48)]:
    for bar, v in zip(bars, vals):
        ax2.text(
            bar.get_x() + bar.get_width() / 2, v + 0.9,
            f"{v:.1f}k", ha="center", va="bottom", fontsize=8.5, fontweight="bold"
        )

ax2.annotate(
    "40B pays the full 2-slot\npenalty (+99% SSTORE,\n+34% verify); 48B pays\nthe exact same 2-slot cost",
    xy=(0.12, 44.8), xytext=(0.74, 29.0),
    fontsize=9.0, fontweight="bold", color="#92400e",
    bbox=dict(boxstyle="round,pad=0.35", facecolor="#fffbeb", edgecolor="#f59e0b", lw=0.9),
    arrowprops=dict(arrowstyle="->", color="#d97706", lw=1.3),
)

ax2.set_title("B. Pure EVM Execution Gas: 40B & 48B Both Spill to 2 Words")
ax2.set_ylabel("Execution Gas (thousands, excl. 21k tx base)")
ax2.set_xticks(x)
ax2.set_xticklabels(metrics)
ax2.set_ylim(0, 60)
ax2.grid(True, axis="y", linestyle=":", alpha=0.5)
ax2.legend(loc="upper right", fontsize=8.1, framealpha=0.95)
ax2.text(
    0.5, -0.17,
    "*verifyMerkle40/48 includes 192 gas of 2-word tail simulation (~1.95k net 2-word EVM overhead).",
    transform=ax2.transAxes, ha="center", fontsize=7.8, color="#555555", style="italic"
)

fig.suptitle(
    "100-Year Ethereum State-Tree Hashes: SHA3-384 vs. SHAKE256 / TurboSHAKE256 & 40B/48B EVM Spill",
    fontsize=12.6, fontweight="bold", y=0.99
)
plt.tight_layout(rect=[0, 0.03, 1, 0.95])

out1 = "/Users/cruzmolina/Documents/state-tree-hash-bench/assets/state_tree_hash_bench.png"
os.makedirs(os.path.dirname(out1), exist_ok=True)
plt.savefig(out1, dpi=220)
plt.close(fig)
print(f"Saved {out1}")

# ==============================================================================
# Figure 2: Follow-up chart for PBT Wide Stems & Split-Key ERC-20 Gas
# ==============================================================================
fig2, (p1, p2) = plt.subplots(1, 2, figsize=(13.4, 5.2), dpi=220)
fig2.patch.set_facecolor("white")

stems = [
    "31B stem\n(32B key, 80B in)\n82b BHT",
    "47B stem\n(48B key, 96B in)\n125b BHT",
    "48B stem\n(49B key, 97B in)\n128b BHT",
    "63B stem\n(64B key, 112B in)\n168b BHT",
]
x1 = np.arange(len(stems))
bw = 0.19

s_turbo = [116.0, 116.8, 118.1, 117.4]
s_hw    = [100.1,  98.1, 100.9, 200.3]
s_shake = [218.2, 216.8, 219.1, 219.7]
s_sha3  = [218.1, 214.1, 217.4, 418.4]

r1 = p1.bar(x1 - 1.5 * bw, s_turbo, width=bw, color="#7c3aed", label="TurboSHAKE256-384 (12r, r=136B)")
r2 = p1.bar(x1 - 0.5 * bw, s_hw,    width=bw, color="#059669", label="SHA-384 (ARMv8 HW, 128B blk)")
r3 = p1.bar(x1 + 0.5 * bw, s_shake, width=bw, color="#2563eb", label="SHAKE256-384 (24r, r=136B)")
r4 = p1.bar(x1 + 1.5 * bw, s_sha3,  width=bw, color="#dc2626", label="SHA3-384 (24r, r=104B)")

for bars, vals in [(r1, s_turbo), (r2, s_hw), (r3, s_shake), (r4, s_sha3)]:
    for bar, v in zip(bars, vals):
        p1.text(
            bar.get_x() + bar.get_width() / 2, v + 6,
            f"{v:.0f}", ha="center", va="bottom", fontsize=7.6, fontweight="bold"
        )

p1.annotate(
    "At 63B stem (112 B, d=0):\nSHA3-384 spills to 2 perms (418 ns)\n& SHA-384 HW spills to 2 blocks (200 ns);\nTurboSHAKE256 stays 1 perm (117 ns)",
    xy=(3 + 1.5 * bw, 418.4), xytext=(0.15, 295),
    fontsize=8.3, fontweight="bold", color="#991b1b",
    bbox=dict(boxstyle="round,pad=0.35", facecolor="#fff5f5", edgecolor="#dc2626", lw=0.9),
    arrowprops=dict(arrowstyle="->", color="#dc2626", lw=1.3),
)

p1.set_title("A. EIP-7864 PBT StemNode Hash (stem || 0x00 || 48B root, d=0)")
p1.set_ylabel("Latency (ns / hash, p10 of 15 trials, M2 Pro)")
p1.set_xticks(x1)
p1.set_xticklabels(stems, fontsize=8.7)
p1.set_ylim(0, 540)
p1.grid(True, axis="y", linestyle=":", alpha=0.5)
p1.legend(loc="upper left", ncol=2, fontsize=7.5, framealpha=0.95)

# Panel B: ERC-20 Standard (1x 32B key) vs Solidity Split-Key Mirror (2x 32B keys)
tx_cases = [
    "Existing Recipient\n(2 warm SSTOREs vs 4)",
    "New Recipient\n(1 cold+1 warm vs 2+2)",
]
x2 = np.arange(len(tx_cases))
w2 = 0.28

gas_std   = [10.868, 27.968]
gas_split = [21.335, 55.535]

c1 = p2.bar(x2 - w2 / 2, gas_std,   width=w2, color="#2563eb", label="Standard 1-key ERC-20 (or native wide-key SLOAD)")
c2 = p2.bar(x2 + w2 / 2, gas_split, width=w2, color="#dc2626", label="Solidity 2-key split workaround (still fails 1-key coll)")

for bars, vals in [(c1, gas_std), (c2, gas_split)]:
    for bar, v in zip(bars, vals):
        p2.text(
            bar.get_x() + bar.get_width() / 2, v + 1.1,
            f"{v:.1f}k", ha="center", va="bottom", fontsize=9.0, fontweight="bold"
        )

p2.annotate(
    "Solidity 2-key split:\n+96% to +99% pure exec gas\nAND a single 32B key collision\n(85b BHT) still freezes funds",
    xy=(1 + w2 / 2, 55.535), xytext=(0.02, 41.5),
    fontsize=8.6, fontweight="bold", color="#991b1b",
    bbox=dict(boxstyle="round,pad=0.35", facecolor="#fff5f5", edgecolor="#dc2626", lw=0.9),
    arrowprops=dict(arrowstyle="->", color="#dc2626", lw=1.3),
)

p2.set_title("B. ERC-20 Pure Execution Gas: 1-Key vs. 2-Key Solidity Split")
p2.set_ylabel("Pure EVM Execution Gas (thousands, --no-isolate)")
p2.set_xticks(x2)
p2.set_xticklabels(tx_cases, fontsize=9.2)
p2.set_ylim(0, 68)
p2.grid(True, axis="y", linestyle=":", alpha=0.5)
p2.legend(loc="upper left", fontsize=7.9, framealpha=0.95)

fig2.suptitle(
    "Widening Keys at PBT Time: StemNode Sponge Cliffs & Why Solidity 2-Key Splits Fail",
    fontsize=12.8, fontweight="bold", y=0.99
)
plt.tight_layout(rect=[0, 0.02, 1, 0.95])

out2 = "/Users/cruzmolina/Documents/state-tree-hash-bench/assets/pbt_wide_keys_and_turboshake.png"
plt.savefig(out2, dpi=220)
plt.close(fig2)
print(f"Saved {out2}")
