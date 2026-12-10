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
sha3_384 = np.array([221.9, 221.6, 223.4, 441.0, 439.2, 438.8, 438.2, 434.7, 431.6, 446.3, 440.2])
shake256_384 = np.array([225.8, 224.7, 225.3, 225.7, 221.6, 224.0, 225.3, 221.0, 219.9, 225.5, 436.9])
sha384_hw = np.array([104.2, 108.3, 106.4, 108.8, 106.3, 203.7, 201.4, 203.0, 206.4, 204.5, 201.5])
sha256_hw = np.array([47.4, 47.2, 48.6, 46.6, 47.9, 46.1, 47.6, 46.2, 46.8, 46.8, 47.3])

ax1.axvspan(8, 39, color="#fee2e2", alpha=0.55, zorder=0, label="2x SHA3-384 cliff window (d = 8..39 B)")
ax1.plot(d, sha3_384, marker="o", linewidth=2.4, markersize=5.5, color="#dc2626", label="SHA3-384 (r=104 B, c=768)")
ax1.plot(d, shake256_384, marker="s", linewidth=2.4, markersize=5.5, color="#2563eb", label="SHAKE256-384 (r=136 B, c=512)")
ax1.plot(d, sha384_hw, marker="^", linewidth=2.2, markersize=5.5, color="#059669", label="SHA-384 (ARMv8 FEAT_SHA512 HW)")
ax1.plot(d, sha256_hw, marker="d", linewidth=1.6, linestyle="--", markersize=4.5, color="#6b7280", label="SHA-256 32B baseline (HW)")

ax1.annotate(
    "SHA3-384 spills to 2 perms\nat d = 8 B (104 B = r)\n441 ns vs 226 ns (1.95x)",
    xy=(8, 441.0), xytext=(10.8, 355),
    fontsize=9.0, fontweight="bold", color="#991b1b",
    bbox=dict(boxstyle="round,pad=0.35", facecolor="#fff5f5", edgecolor="#dc2626", lw=0.9),
    arrowprops=dict(arrowstyle="->", color="#dc2626", lw=1.3),
)
ax1.annotate(
    "SHAKE256-384 stays 1 perm\nthrough d = 39 B (135 B)\n(same 192b/128b BHT)",
    xy=(31, 220.0), xytext=(18.0, 265),
    fontsize=8.8, color="#1e3a8a",
    bbox=dict(boxstyle="round,pad=0.32", facecolor="#eff6ff", edgecolor="#2563eb", lw=0.8),
    arrowprops=dict(arrowstyle="->", color="#2563eb", lw=1.2),
)

ax1.set_title("A. 48B 2-to-1 Merkle Node Cliff (Apple M2 Pro, ns/op)")
ax1.set_xlabel("Domain Tag / Tweak / Stem Overhead d (bytes on top of 96B node)")
ax1.set_ylabel("Median Latency (ns / compression, 9 trials)")
ax1.set_xlim(-1, 41.5)
ax1.set_ylim(0, 515)
ax1.grid(True, linestyle=":", alpha=0.5)
ax1.legend(loc="lower right", fontsize=8.3, framealpha=0.94)

# ── Panel B: Foundry EVM Gas Penalty (32B vs 40B vs 48B) ──
metrics = [
    "storeRoot\n(Cold SSTORE)",
    "loadRoot\n(Cold SLOAD)",
    "verifyMerkle\n(Depth 32 Exec)",
]
g32 = [44.208, 2.471, 6.304]
g40 = [66.796, 4.726, 8.443]
g48 = [66.808, 4.636, 8.465]

x = np.arange(len(metrics))
w = 0.25

b1 = ax2.bar(x - w, g32, width=w, color="#64748b", label="32B (1 word/slot | 85b BHT, 102b CNS)")
b2 = ax2.bar(x,     g40, width=w, color="#f59e0b", label="40B (2 words/slots | 106b BHT, 128b CNS)")
b3 = ax2.bar(x + w, g48, width=w, color="#2563eb", label="48B (2 words/slots | 128b BHT, 153b CNS)")

for bars, vals in [(b1, g32), (b2, g40), (b3, g48)]:
    for bar, v in zip(bars, vals):
        ax2.text(
            bar.get_x() + bar.get_width() / 2, v + 1.2,
            f"{v:.1f}k", ha="center", va="bottom", fontsize=8.5, fontweight="bold"
        )

ax2.annotate(
    "40B pays the full 2-slot\npenalty (+51% SSTORE,\n+34% verify); 48B adds\n+12 / +22 gas (+0.02-0.26%)",
    xy=(0.12, 66.8), xytext=(0.78, 47.0),
    fontsize=9.0, fontweight="bold", color="#92400e",
    bbox=dict(boxstyle="round,pad=0.35", facecolor="#fffbeb", edgecolor="#f59e0b", lw=0.9),
    arrowprops=dict(arrowstyle="->", color="#d97706", lw=1.3),
)

ax2.set_title("B. EVM Gas Cost: 40B vs 48B Both Spill to 2 Words (Foundry)")
ax2.set_ylabel("Gas (thousands, Solc 0.8.28 Cancun)")
ax2.set_xticks(x)
ax2.set_xticklabels(metrics)
ax2.set_ylim(0, 82)
ax2.grid(True, axis="y", linestyle=":", alpha=0.5)
ax2.legend(loc="upper right", fontsize=8.2, framealpha=0.95)

fig.suptitle(
    "100-Year Ethereum State-Tree Hashes: SHA3-384 Rate Cliff vs. SHAKE256-384 & 40B/48B EVM Spill",
    fontsize=13, fontweight="bold", y=0.99
)
plt.tight_layout(rect=[0, 0, 1, 0.95])

out_path = "/Users/cruzmolina/Documents/state-tree-hash-bench/assets/state_tree_hash_bench.png"
os.makedirs(os.path.dirname(out_path), exist_ok=True)
plt.savefig(out_path, dpi=220)
print(f"Saved {out_path}")
