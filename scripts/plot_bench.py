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

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.2), dpi=220)
fig.patch.set_facecolor("white")

# ── Panel A: 2-to-1 48B Merkle Compression Latency vs Domain/Tweak Overhead d ──
d = np.array([0, 1, 7, 8, 15, 16, 23, 24, 31, 39, 40])
sha3_384 = np.array([217.3, 217.5, 212.7, 426.5, 425.2, 419.7, 430.2, 432.2, 430.1, 432.0, 420.8])
shake256_384 = np.array([215.7, 216.8, 213.9, 219.0, 211.8, 220.6, 219.0, 226.6, 217.9, 217.9, 427.4])
sha384_hw = np.array([101.1, 101.9, 102.3, 101.8, 101.8, 193.4, 210.4, 197.3, 199.6, 199.6, 196.3])
sha256_hw = np.array([46.0, 44.9, 45.7, 45.6, 45.1, 45.6, 45.9, 46.0, 45.5, 47.5, 44.6])

ax1.axvspan(8, 39, color="#fee2e2", alpha=0.55, zorder=0, label="2x SHA3-384 cliff window (d = 8..39 B)")
ax1.plot(d, sha3_384, marker="o", linewidth=2.4, markersize=5.5, color="#dc2626", label="SHA3-384 (r=104 B, c=768)")
ax1.plot(d, shake256_384, marker="s", linewidth=2.4, markersize=5.5, color="#2563eb", label="SHAKE256-384 (r=136 B, c=512)")
ax1.plot(d, sha384_hw, marker="^", linewidth=2.2, markersize=5.5, color="#059669", label="SHA-384 (ARMv8 FEAT_SHA512 HW)")
ax1.plot(d, sha256_hw, marker="d", linewidth=1.6, linestyle="--", markersize=4.5, color="#6b7280", label="SHA-256 32B baseline (HW)")

ax1.annotate(
    "SHA3-384 spills to 2 perms\nat d = 8 B (104 B = r)\n427 ns vs 219 ns (1.95x)",
    xy=(8, 426.5), xytext=(10.5, 338),
    fontsize=9.0, fontweight="bold", color="#991b1b",
    bbox=dict(boxstyle="round,pad=0.35", facecolor="#fff5f5", edgecolor="#dc2626", lw=0.9),
    arrowprops=dict(arrowstyle="->", color="#dc2626", lw=1.3),
)
ax1.annotate(
    "SHAKE256-384 stays 1 perm\nthrough d = 39 B (135 B)\n(same 192b/128b BHT coll)",
    xy=(31, 217.9), xytext=(17.5, 258),
    fontsize=8.7, color="#1e3a8a",
    bbox=dict(boxstyle="round,pad=0.32", facecolor="#eff6ff", edgecolor="#2563eb", lw=0.8),
    arrowprops=dict(arrowstyle="->", color="#2563eb", lw=1.2),
)

ax1.set_title("A. 48B 2-to-1 Merkle Node Cliff (Apple M2 Pro, ns/op)")
ax1.set_xlabel("Domain Tag / Tweak / Stem Overhead d (bytes on top of 96B node)")
ax1.set_ylabel("Latency (ns / compression, p10 of 15 trials)")
ax1.set_xlim(-1, 41.5)
ax1.set_ylim(0, 500)
ax1.grid(True, linestyle=":", alpha=0.5)
ax1.legend(loc="lower right", fontsize=8.3, framealpha=0.94)

# ── Panel B: Pure EVM Execution Gas (Foundry / Solc 0.8.28 Cancun, excl. 21k tx base) ──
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
    "40B pays the full 2-slot\npenalty (+99% SSTORE,\n+34% verify); 48B matches\nwithin <0.3% dispatch noise",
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
    "100-Year Ethereum State-Tree Hashes: SHA3-384 Rate Cliff vs. SHAKE256-384 & 40B/48B EVM Spill",
    fontsize=13, fontweight="bold", y=0.99
)
plt.tight_layout(rect=[0, 0.03, 1, 0.95])

out_path = "/Users/cruzmolina/Documents/state-tree-hash-bench/assets/state_tree_hash_bench.png"
os.makedirs(os.path.dirname(out_path), exist_ok=True)
plt.savefig(out_path, dpi=220)
print(f"Saved {out_path}")
